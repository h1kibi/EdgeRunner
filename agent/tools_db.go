package agent

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/go-sql-driver/mysql"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
	mssql "github.com/microsoft/go-mssqldb"
	"github.com/redis/go-redis/v9"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const (
	dbMaxRows        = 200
	dbMaxFieldBytes  = 2 << 10
	dbStatementLimit = 15 * time.Second
)

// mssqlReadOnlyUnsupported is the fast-fail explanation for SQL Server query
// mode without an explicit write declaration. SQL Server has no read-only
// transaction, so the only honest control is an operator-approved write action.
const mssqlReadOnlyUnsupported = "SQL Server没有只读事务，未声明 allow_write=true时 query模式拒绝执行；如需运行单条只读查询，请显式传 allow_write=true，该调用按写动作进入许可与审批，SQL仍经过只读语句检查；数据库层强制只读只在 PostgreSQL或 MySQL的只读事务下成立"

func (t *ToolSet) dbInspect() actool.CoreTool {
	return writeTool("db_inspect",
		"纯 Go直连 mysql / postgres / mssql / redis，验证连通与认证，列出库表摘要，定位口令、哈希、令牌与连接串线索，或执行受控 SQL查询。query模式下 PostgreSQL在 BEGIN READ ONLY、MySQL在 START TRANSACTION READ ONLY强制的只读事务内执行，声明 allow_write=true也不放宽；SQL Server没有只读事务，query模式默认拒绝，必须显式传 allow_write=true，该调用按写动作进入许可与审批，所有 query仍经过只读 SQL关键字检查。单次最多200行、单字段2KB，敏感采样包在有界子查询内；文本结果做 UTF-8/GB18030/Latin1乱码修复后再匹配证据。secrets模式把命中值加密登记为凭据，并同时登记可复用的 host:port endpoint与 protocol，只返回列名、用户名、`credential_id`与掩码提示，不回显明文；query模式按请求返回只读查询结果，未登记秘密不做猜测性脱敏。redis只允许 PING/INFO/DBSIZE/SCAN/TYPE/GETRANGE/HSCAN有界读取，禁止 HGETALL。smb与 winrm只做 ping模式的认证握手探测：smb完成 SMB2 NEGOTIATE + SESSION_SETUP的 NTLMv2认证，winrm完成 /wsman的 Negotiate/NTLMv2握手；不执行 SMB文件/管道操作，不执行 WinRM命令，Kerberos、证书与哈希传递不支持；要求额外 SPNEGO认证轮次（如 mechListMIC）的服务端会返回认证未确认而不是成功。返回结构化引用 db:<id>。",
		obj(map[string]any{
			"kind":          map[string]any{"type": "string", "enum": []string{"mysql", "postgres", "mssql", "redis", "smb", "winrm"}, "description": "协议：mysql/postgres/mssql/redis数据库，smb/winrm只做 Windows认证握手"},
			"host":          str("数据库主机或 Windows主机"),
			"port":          intp("端口；缺省按类型3306/5432/1433/6379/445/5985"),
			"database":      str("数据库名（redis用数字 DB序号，缺省0；smb/winrm忽略）"),
			"username":      str("用户名；Windows域账号可写 DOMAIN\\user或 user@domain"),
			"credential_id": idp("任务账本凭据 id"),
			"network_zone":  str("可选：本次认证记录使用的网络区（取 graph_overview/credential_matrix 的 network_zone）；认证预算合并同一目标的所有网络区"),
			"password":      str("密码（可选，优先 credential_id；明文参数仅用于兼容且会被脱敏）"),
			"pivot":         str("跳板名称（可选）"),
			"mode":          map[string]any{"type": "string", "enum": []string{"ping", "schema", "secrets", "query"}, "description": "操作模式，默认 ping；smb/winrm只支持 ping"},
			"query":         str("只读 SQL（mode=query）或 redis单条读取命令"),
			"allow_write":   boolp("SQL Server query模式的显式声明，默认 false时拒绝执行；声明后该调用按写动作审批，SQL仍只接受只读语句。PostgreSQL/MySQL的只读事务不受此参数影响"),
			"limit":         intp("返回行数上限，默认20，最大200"),
			"insecure_tls":  boolp("winrm5986是否跳过 TLS证书校验，默认 false"),
		}, "kind", "host"),
		func(ctx context.Context, in json.RawMessage) (result actool.Result, resultErr error) {
			var a struct {
				Kind         string `json:"kind"`
				Host         string `json:"host"`
				Port         int    `json:"port"`
				Database     string `json:"database"`
				Username     string `json:"username"`
				CredentialID int64  `json:"credential_id"`
				NetworkZone  string `json:"network_zone"`
				Password     string `json:"password"`
				Pivot        string `json:"pivot"`
				Mode         string `json:"mode"`
				Query        string `json:"query"`
				AllowWrite   bool   `json:"allow_write"`
				Limit        int    `json:"limit"`
				InsecureTLS  bool   `json:"insecure_tls"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("db_inspect参数不是合法 JSON：" + err.Error()), nil
			}
			zone, err := db.NormalizeTaskNetworkZone(t.taskID, a.NetworkZone)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			a.NetworkZone = zone
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			defaultPort := map[string]int{
				"mysql": 3306, "postgres": 5432, "mssql": 1433, "redis": 6379,
				"smb": 445, "winrm": 5985,
			}[kind]
			if defaultPort == 0 {
				return actool.Errorf("kind必须是 mysql、postgres、mssql、redis、smb或 winrm"), nil
			}
			host, port, err := hostPort(a.Host, a.Port, defaultPort)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mode := strings.ToLower(strings.TrimSpace(a.Mode))
			if mode == "" {
				mode = "ping"
			}
			// Validate everything that does not need a connection before the
			// attempt is reserved, so a local parameter error never spends an
			// authentication budget.
			if err := validateDBInspectRequest(kind, mode, a.Query, a.AllowWrite); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			password := a.Password
			username := strings.TrimSpace(a.Username)
			if a.CredentialID > 0 {
				if t.creds == nil {
					return actool.Errorf("读取凭据需要任务凭据服务；当前运行未配置"), nil
				}
				blocked, why, berr := t.creds.CheckBreaker(t.taskID, a.CredentialID, time.Now())
				if berr != nil {
					return actool.Errorf("检查凭据熔断状态失败：" + berr.Error()), nil
				}
				if !blocked {
					return actool.Errorf("凭据已熔断：" + why), nil
				}
				cred, gerr := t.creds.Get(t.taskID, a.CredentialID)
				if gerr != nil {
					return actool.Errorf("读取凭据失败：" + gerr.Error()), nil
				}
				if cred == nil {
					return actool.Errorf("凭据不存在或不属于本任务"), nil
				}
				if username == "" {
					username = strings.TrimSpace(cred.Username)
				}
				if (kind == "smb" || kind == "winrm") && strings.EqualFold(strings.TrimSpace(cred.Kind), "hash") {
					return actool.Errorf("smb/winrm认证握手只支持明文口令；该凭据是哈希，哈希传递（pass-the-hash）不在本能力边界内"), nil
				}
			}
			pivotName := strings.TrimSpace(a.Pivot)
			pivotEpoch := t.pivotInstanceEpoch(pivotName)
			rawURL := kind + "://" + host + ":" + strconv.Itoa(port)
			if err := t.checkEgress(ctx, pivotName, host, port, rawURL); err != nil {
				// The credential was not sent; policy refusal is not an attempt.
				return actool.Errorf("db_inspect 被出站检查拒绝：" + err.Error()), nil
			}
			ref := dbInspectRef(kind, host, port, a.Database)
			limit := a.Limit
			if limit <= 0 {
				limit = 20
			}
			if limit > dbMaxRows {
				limit = dbMaxRows
			}
			var budget *credentialAttemptBudget
			if a.CredentialID > 0 {
				var berr error
				budget, berr = t.reserveCredentialAttempt(a.CredentialID, username, host, port, kind, a.NetworkZone)
				if berr != nil {
					return actool.Errorf(berr.Error()), nil
				}
				defer func() { result = budget.abandonResult(result) }()
				secret, _, derr := t.creds.Decrypt(t.taskID, a.CredentialID)
				if derr != nil {
					return actool.Errorf("解密凭据失败：" + derr.Error()), nil
				}
				password = secret
			}
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				return t.dialTarget(ctx, pivotName, network, addr, rawURL)
			}
			runCtx, cancel := context.WithTimeout(ctx, dbStatementLimit+20*time.Second)
			defer cancel()

			var out map[string]any
			var runErr error
			switch kind {
			case "mysql":
				out, runErr = t.dbInspectMySQL(runCtx, dial, host, port, a.Database, username, password, mode, a.Query, limit, ref)
			case "postgres":
				out, runErr = t.dbInspectPostgres(runCtx, dial, host, port, a.Database, username, password, mode, a.Query, limit, ref)
			case "mssql":
				out, runErr = t.dbInspectMSSQL(runCtx, dial, host, port, a.Database, username, password, mode, a.Query, a.AllowWrite, limit, ref)
			case "redis":
				out, runErr = t.dbInspectRedis(runCtx, dial, host, port, a.Database, username, password, mode, a.Query, limit, ref)
			case "smb", "winrm":
				out, runErr = t.dbInspectWindows(runCtx, dial, host, port, kind, username, password, a.InsecureTLS)
			}
			// SMB/WinRM认证成功只证明凭据被接受，不等同数据库访问能力；控制点
			//按实际协议登记，能力账本不为未知 kind凭空生成能力。
			controlKind, controlNote := "db_exec", "数据库认证成功"
			if kind == "smb" || kind == "winrm" {
				controlKind, controlNote = kind, kind+"认证成功"
			}
			if runErr != nil {
				if serr := settleDBAttempt(budget, runErr); serr != nil {
					return actool.Errorf(fmt.Sprintf("db_inspect %s 的认证结算或退回失败：%s；本次失败：%s",
						ref, serr.Error(), classifyDBError(runErr))), nil
				}
				resultKind, resultText := classifyDBErrorKind(runErr), classifyDBError(runErr)
				var local *dbLocalError
				if errors.As(runErr, &local) {
					// Local parameter mistakes are reported verbatim; they carry
					// no target-controlled text.
					resultKind, resultText = "parameter", local.err.Error()
				}
				result, err := jsonResult(map[string]any{
					"ref": ref, "kind": kind, "host": host, "port": port,
					"error_kind": resultKind,
					"error":      resultText,
				})
				result.IsError = true
				return result, err
			}
			// Register before recording success so the auth_ok fact anchors to the
			// control-point asset instead of an empty host match.
			reg, regErr := t.registerControlPoint(controlPoint{
				Kind: controlKind, Host: host, Port: port, Service: kind,
				Username: username, Privilege: "user",
				Pivot: pivotName, PivotEpoch: pivotEpoch,
				Fingerprint: dbEntryFingerprint(kind, username, host, port),
				Note:        controlNote, CredentialID: a.CredentialID,
			})
			if regErr != nil {
				log.Printf("[db_inspect] 登记数据库控制点失败 task_id=%d pivot=%q host=%s port=%d: %v",
					t.taskID, pivotName, host, port, regErr)
				out["foothold_registered"] = false
				out["foothold_error"] = regErr.Error()
			} else {
				out["foothold_registered"] = true
				out["foothold_id"] = reg.FootholdID
				out["network_zone"] = reg.NetworkZone
				if reg.ViaFootholdID > 0 {
					out["via_foothold_id"] = reg.ViaFootholdID
				}
				applyControlPointCapability(out, reg)
			}
			if a.CredentialID > 0 {
				if serr := budget.settle(db.AttemptOK, "", "", true); serr != nil {
					return actool.Errorf(fmt.Sprintf("db_inspect %s 认证已成功但结果未记录：%s", ref, serr.Error())), nil
				}
				out["credential_health"] = "ok"
			}
			out["ref"] = ref
			return jsonResult(out)
		})
}

func dbInspectRef(kind, host string, port int, database string) string {
	sum := sha256Hex([]byte(kind + "|" + host + "|" + strconv.Itoa(port) + "|" + database))
	return "db:" + sum[:16]
}

// validateDBInspectRequest rejects local parameter mistakes before a connection
// or reservation exists. Query shape is part of the request: checking it after
// Ping would turn a local rejection into a spent authentication attempt.
// allowWrite is the explicit MSSQL declaration; it never reaches PostgreSQL or
// MySQL, whose read-only transactions stay mandatory.
func validateDBInspectRequest(kind, mode, query string, allowWrite bool) error {
	if kind == "smb" || kind == "winrm" {
		if mode != "ping" {
			return fmt.Errorf("%s只支持 mode=ping：本能力只做认证握手，不读取文件、管道或执行远程命令", kind)
		}
		return nil
	}
	switch mode {
	case "ping", "schema", "secrets":
		return nil
	case "query":
	default:
		return fmt.Errorf("mode 必须是 ping、schema、secrets 或 query")
	}
	if kind == "mssql" && !allowWrite {
		return errors.New(mssqlReadOnlyUnsupported)
	}
	if kind == "redis" {
		_, _, err := parseRedisReadOnlyQuery(query)
		return err
	}
	if strings.TrimSpace(query) == "" {
		return fmt.Errorf("查询为空")
	}
	if !isReadOnlySQL(query) {
		return fmt.Errorf("只允许单条只读查询（SELECT/SHOW/DESCRIBE/EXPLAIN/WITH），拒绝写关键字、可写CTE与多语句")
	}
	return nil
}

// settleDBAttempt records one db_inspect failure. A post-auth failure consumed
// the credential even when the wrapped driver error looks like a dial or
// parameter error, so dbPostAuthError is recognised before failedBeforeAuth.
// A failed writeback or refund is returned to the caller, which must stop
// reporting the attempt as settled.
func settleDBAttempt(budget *credentialAttemptBudget, err error) error {
	status, errorKind := classifyDBAttempt(err)
	switch {
	case status == db.AttemptOK:
		return budget.settle(db.AttemptOK, "", "", true)
	case failedBeforeAuth(err):
		// The transport was never established. Keep the failure visible but
		// refund the attempt.
		if status == "" {
			status, errorKind = db.AttemptNetErr, db.AttemptErrorTransport
		}
		return budget.settle(status, errorKind, classifyDBError(err), false)
	case status == "":
		// Local parameter or tool rejection: no authentication was launched,
		// so give the reserved attempt back. A failed refund stays reported.
		return budget.release()
	default:
		return budget.settle(status, errorKind, classifyDBError(err), true)
	}
}

// dbDriverConfigError hides the driver's own error text. DSNs embed the
// password and the drivers echo the DSN in configuration failures.
func dbDriverConfigError(kind string) error {
	return localDBError(fmt.Errorf("%s 驱动配置无效", kind))
}

// sqlSession is one pinned, already authenticated database connection. Every
// statement of an attempt runs on it, so database/sql cannot silently dial a
// second connection and authenticate again under the same reserved attempt.
type sqlSession interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// openSQLSession pins one pooled connection and authenticates it once. The
// reserved attempt covers exactly this connection: a later bad-connection error
// fails the call instead of reconnecting.
func openSQLSession(ctx context.Context, sqlDB *sql.DB) (*sql.Conn, error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return nil, err
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err = conn.PingContext(pingCtx)
	cancel()
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (t *ToolSet) dbInspectMySQL(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, limit int, ref string) (map[string]any, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.DialFunc = dial
	cfg.Addr = addr
	cfg.User = username
	cfg.Passwd = password
	cfg.DBName = database
	cfg.Timeout = 10 * time.Second
	cfg.ReadTimeout = dbStatementLimit
	cfg.WriteTimeout = dbStatementLimit
	cfg.AllowNativePasswords = true
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, dbDriverConfigError("mysql")
	}
	sqlDB := sql.OpenDB(connector)
	defer sqlDB.Close()
	conn, err := openSQLSession(ctx, sqlDB)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return t.runSQLInspect(ctx, conn, "mysql", mode, query, false, limit, ref, net.JoinHostPort(host, strconv.Itoa(port)), func(ctx context.Context, q string) ([]string, [][]any, error) {
		return queryRows(ctx, conn, q)
	})
}

func (t *ToolSet) dbInspectPostgres(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, limit int, ref string) (map[string]any, error) {
	conn, sqlDB, err := openPostgresSession(ctx, dial, host, port, database, username, password)
	if err != nil {
		return nil, err
	}
	defer sqlDB.Close()
	defer conn.Close()
	return t.runSQLInspect(ctx, conn, "postgres", mode, query, false, limit, ref, net.JoinHostPort(host, strconv.Itoa(port)), func(ctx context.Context, q string) ([]string, [][]any, error) {
		if _, err := conn.ExecContext(ctx, "SET statement_timeout = '"+strconv.Itoa(int(dbStatementLimit/time.Millisecond))+"ms'"); err != nil {
			return nil, nil, err
		}
		return queryRows(ctx, conn, q)
	})
}

// openPostgresSession builds the connection from typed fields. A conninfo
// string would terminate a quoted value at the first quote, so a password
// containing a single quote could never be attempted.
func openPostgresSession(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password string) (*sql.Conn, *sql.DB, error) {
	cfg, err := pgx.ParseConfig("sslmode=prefer connect_timeout=10")
	if err != nil {
		return nil, nil, dbDriverConfigError("postgres")
	}
	cfg.Host = host
	cfg.Port = uint16(port)
	cfg.Database = database
	cfg.User = username
	cfg.Password = password
	// ParseConfig built the plaintext fallback for its placeholder host; rebuild
	// it for the real target so sslmode=prefer still falls back on the same host.
	cfg.Fallbacks = []*pgconn.FallbackConfig{{Host: host, Port: uint16(port)}}
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr)
	}
	sqlDB := stdlib.OpenDB(*cfg)
	conn, err := openSQLSession(ctx, sqlDB)
	if err != nil {
		sqlDB.Close()
		return nil, nil, err
	}
	return conn, sqlDB, nil
}

func (t *ToolSet) dbInspectMSSQL(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, allowWrite bool, limit int, ref string) (map[string]any, error) {
	open := func(dsn string) (*sql.DB, error) {
		connector, err := mssql.NewConnector(dsn)
		if err != nil {
			return nil, dbDriverConfigError("mssql")
		}
		connector.Dialer = mssqlDial(dial)
		return sql.OpenDB(connector), nil
	}
	// SQL Server没有只读事务。applicationintent=ReadOnly只面向 Always On的
	//可用性组路由意向，普通实例不会据此拒绝写入；query模式的执行许可由显式
	// allow_write声明和写动作审批承担，SQL仍只接受只读语句。
	readOnly := ""
	if mode == "query" && strings.TrimSpace(database) != "" {
		readOnly = "&applicationintent=ReadOnly"
	}
	sqlDB, err := open(mssqlConnectorDSN(host, port, database, username, password, "encrypt=disable"+readOnly))
	if err != nil {
		return nil, err
	}
	conn, pingErr := openSQLSession(ctx, sqlDB)
	if pingErr != nil {
		sqlDB.Close()
		// Only retry a failure that provably stopped before LOGIN7 was sent.
		// Retrying a login rejection would submit the credential twice under
		// one reserved attempt; such a failure is returned instead.
		if !mssqlFallbackBeforeLogin(pingErr) {
			return nil, pingErr
		}
		// 老版本 SQL Server 不接受 encrypt=disable 的握手参数，退回 false + TLS 1.0。
		sqlDB, err = open(mssqlConnectorDSN(host, port, database, username, password, "encrypt=false&tlsmin=1.0"+readOnly))
		if err != nil {
			return nil, err
		}
		conn, pingErr = openSQLSession(ctx, sqlDB)
		if pingErr != nil {
			sqlDB.Close()
			return nil, pingErr
		}
	}
	defer sqlDB.Close()
	defer conn.Close()
	return t.runSQLInspect(ctx, conn, "mssql", mode, query, allowWrite, limit, ref, net.JoinHostPort(host, strconv.Itoa(port)), func(ctx context.Context, q string) ([]string, [][]any, error) {
		_, _ = conn.ExecContext(ctx, "SET LOCK_TIMEOUT 15000")
		return queryRows(ctx, conn, q)
	})
}

// mssqlConnectorDSN builds one connector URL. The encryption parameters are a
// query string of their own, so a DSN without a database name still needs the
// separator before them.
func mssqlConnectorDSN(host string, port int, database, username, password, params string) string {
	base := "sqlserver://" + urlUser(username) + ":" + urlUser(password) + "@" + net.JoinHostPort(host, strconv.Itoa(port))
	sep := "?"
	if database != "" {
		base += "?database=" + database
		sep = "&"
	}
	return base + sep + params
}

func urlUser(v string) string {
	replacer := strings.NewReplacer("%", "%25", ":", "%3A", "@", "%40", "/", "%2F", "?", "%3F", "&", "%26", "#", "%23", " ", "%20")
	return replacer.Replace(v)
}

type mssqlDial func(context.Context, string, string) (net.Conn, error)

func (d mssqlDial) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}

// mssqlFallbackBeforeLogin reports whether the failure happened during prelogin
// or TLS negotiation, before LOGIN7 carried the credential. A server error
// (including login failure) is never retried: the credential was already
// submitted and one reservation must not cover two authentication attempts.
func mssqlFallbackBeforeLogin(err error) bool {
	if err == nil {
		return false
	}
	var serverErr mssql.Error
	if errors.As(err, &serverErr) {
		return false
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"tls handshake failed",
		"tls handshake flush failed",
		"cannot read handshake packet",
		"expecting prelogin",
		"encrypt negotiation failed",
		"server does not support encryption",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// runSQLInspect drives the shared schema/secrets/query flow over one pinned
// connection that the caller already authenticated with a single Ping.
func (t *ToolSet) runSQLInspect(ctx context.Context, session sqlSession, kind, mode, query string, allowWrite bool, limit int, ref, endpoint string, exec func(context.Context, string) ([]string, [][]any, error)) (map[string]any, error) {
	// SQL Server的只读状态无法由数据库强制：未显式声明 allow_write时连版本
	//查询也不执行，避免把一次缺少审批的可写连接当作只读调用。
	if kind == "mssql" && mode == "query" && !allowWrite {
		return nil, localDBError(errors.New(mssqlReadOnlyUnsupported))
	}
	out := map[string]any{"kind": kind, "mode": mode, "ref": ref}
	out["connected"] = true
	if v := session.QueryRowContext(ctx, versionQuery(kind)); v != nil {
		var version sql.NullString
		if v.Scan(&version) == nil && version.Valid {
			out["version"] = repairDBText(version.String)
		}
	}
	switch mode {
	case "ping":
		return out, nil
	case "schema":
		rows, err := schemaRows(ctx, session, kind)
		if err != nil {
			return nil, postAuthError(err)
		}
		out["schema"] = rows
		return out, nil
	case "query":
		if err := beginReadOnly(ctx, session, kind); err != nil {
			return nil, postAuthError(fmt.Errorf("开启只读事务失败：%w", err))
		}
		defer rollbackReadOnly(ctx, session, kind)
		bounded := boundReadOnlyQuery(query, limit, kind)
		cols, data, err := exec(ctx, bounded)
		if err != nil {
			return nil, postAuthError(err)
		}
		rows := make([]map[string]any, 0, len(data))
		for _, row := range data {
			m := make(map[string]any, len(cols))
			for i, c := range cols {
				m[c] = rowValue(row, i)
			}
			rows = append(rows, m)
		}
		out["columns"] = cols
		out["rows"] = rows
		out["row_count"] = len(rows)
		return out, nil
	case "secrets":
		tables, err := secretCandidateTables(ctx, session, kind, 20)
		if err != nil {
			return nil, postAuthError(err)
		}
		out["candidate_tables"] = tables
		hits, captured := t.scanSQLSecrets(ctx, session, kind, tables, exec, endpoint)
		out["hits"] = hits
		out["captured_credentials"] = captured
		return out, nil
	default:
		// Unreachable after validateDBInspectRequest. Ping already proved the
		// credential authenticated, so this is not a pre-auth rejection.
		return nil, fmt.Errorf("mode 必须是 ping、schema、secrets 或 query")
	}
}

// readOnlyBeginSQL returns the statement that opens a read-only transaction.
// SQL Server has no read-only transaction. Its applicationintent=ReadOnly is an
// Always On routing intent that a normal instance does not enforce, so MSSQL
// query mode is gated by the explicit allow_write declaration instead.
func readOnlyBeginSQL(kind string) (string, bool) {
	switch kind {
	case "postgres":
		return "BEGIN READ ONLY", true
	case "mysql":
		return "START TRANSACTION READ ONLY", true
	}
	return "", false
}

// beginReadOnly refuses to run a query if the read-only transaction cannot be
// opened. Falling through would execute the statement with write permission.
// MSSQL is rejected in runSQLInspect before this point.
func beginReadOnly(ctx context.Context, session sqlSession, kind string) error {
	stmt, _ := readOnlyBeginSQL(kind)
	if stmt == "" {
		return nil
	}
	_, err := session.ExecContext(ctx, stmt)
	return err
}

func rollbackReadOnly(ctx context.Context, session sqlSession, kind string) {
	stmt, transactional := readOnlyBeginSQL(kind)
	if !transactional || stmt == "" {
		return
	}
	rollbackCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := session.ExecContext(rollbackCtx, "ROLLBACK"); err != nil {
		log.Printf("[db_inspect]只读事务回滚失败 kind=%s: %v", kind, err)
	}
}

func versionQuery(kind string) string {
	switch kind {
	case "mysql":
		return "SELECT VERSION()"
	case "postgres":
		return "SELECT version()"
	case "mssql":
		return "SELECT @@VERSION"
	}
	return "SELECT 1"
}

func schemaRows(ctx context.Context, session sqlSession, kind string) ([]map[string]any, error) {
	var query string
	switch kind {
	case "mysql":
		query = `SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns ORDER BY table_schema, table_name, ordinal_position LIMIT 500`
	case "postgres":
		query = `SELECT table_schema, table_name, column_name, data_type FROM information_schema.columns ORDER BY table_schema, table_name, ordinal_position LIMIT 500`
	case "mssql":
		query = `SELECT TOP 500 TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE FROM INFORMATION_SCHEMA.COLUMNS ORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION`
	default:
		return nil, fmt.Errorf("schema 不支持 %s", kind)
	}
	cols, data, err := queryRows(ctx, session, query)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(data))
	for _, row := range data {
		m := map[string]any{}
		for i, c := range cols {
			m[c] = rowValue(row, i)
		}
		out = append(out, m)
	}
	return out, nil
}

func secretCandidateTables(ctx context.Context, session sqlSession, kind string, limit int) ([]string, error) {
	var query string
	switch kind {
	case "mysql":
		query = fmt.Sprintf(`SELECT CONCAT(table_schema,'.',table_name) FROM information_schema.columns WHERE column_name REGEXP 'pass|pwd|secret|token|hash|key|cred' GROUP BY table_schema, table_name LIMIT %d`, limit)
	case "postgres":
		query = fmt.Sprintf(`SELECT table_schema||'.'||table_name FROM information_schema.columns WHERE column_name ~* 'pass|pwd|secret|token|hash|key|cred' GROUP BY table_schema, table_name LIMIT %d`, limit)
	case "mssql":
		query = fmt.Sprintf(`SELECT TOP %d TABLE_SCHEMA+'.'+TABLE_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE COLUMN_NAME LIKE '%%pass%%' OR COLUMN_NAME LIKE '%%pwd%%' OR COLUMN_NAME LIKE '%%secret%%' OR COLUMN_NAME LIKE '%%token%%' OR COLUMN_NAME LIKE '%%hash%%' GROUP BY TABLE_SCHEMA, TABLE_NAME`, limit)
	default:
		return nil, fmt.Errorf("secrets 不支持 %s", kind)
	}
	_, data, err := queryRows(ctx, session, query)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(data))
	for _, row := range data {
		name := strings.TrimSpace(repairDBText(fmt.Sprint(row[0])))
		if name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}

func (t *ToolSet) scanSQLSecrets(ctx context.Context, session sqlSession, kind string, tables []string, exec func(context.Context, string) ([]string, [][]any, error), endpoint string) ([]map[string]any, int) {
	hits := make([]map[string]any, 0, 12)
	captured := 0
	for _, table := range tables {
		if len(hits) >= 12 {
			break
		}
		query := boundedSelect(kind, table, 50)
		cols, data, err := exec(ctx, query)
		if err != nil {
			continue
		}
		for _, row := range data {
			m := map[string]any{}
			for i, c := range cols {
				m[c] = rowValue(row, i)
			}
			if hit, secret := sensitiveHit(cols, m); hit != nil {
				if stored, ok := t.captureDBCredential(kind, endpoint, m, hit, secret); ok {
					captured++
					hit["credential_id"] = stored.ID
					hit["secret_hint"] = stored.SecretHint
				} else {
					hit["captured"] = false
				}
				hits = append(hits, hit)
			}
			if len(hits) >= 12 {
				break
			}
		}
	}
	return hits, captured
}

func boundedSelect(kind, table string, limit int) string {
	// table 来自 information_schema 查询结果，仅允许标识符字符，杜绝拼接注入。
	if !safeQualifiedIdentifier(table) {
		return ""
	}
	switch kind {
	case "mssql":
		return fmt.Sprintf("SELECT TOP %d * FROM %s", limit, table)
	default:
		return fmt.Sprintf("SELECT * FROM %s LIMIT %d", table, limit)
	}
}

func safeQualifiedIdentifier(name string) bool {
	if name == "" || len(name) > 200 {
		return false
	}
	for _, r := range name {
		if r == '_' || r == '.' || r == '$' || r == '-' || r == '#' ||
			(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			continue
		}
		return false
	}
	return true
}

var sensitiveColumnTokens = []string{
	"password", "passwd", "pwd", "secret", "token", "apikey", "api_key", "access_key",
	"private_key", "hash", "credential", "connection", "dsn",
}

func sensitiveColumn(name string) bool {
	lower := strings.ToLower(name)
	for _, token := range sensitiveColumnTokens {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

// sensitiveHit locates one credential-looking column. The raw value is returned
// separately so the caller can encrypt it; it must never be copied into a tool
// result.
func sensitiveHit(cols []string, row map[string]any) (map[string]any, string) {
	for _, c := range cols {
		if !sensitiveColumn(c) {
			continue
		}
		value := strings.TrimSpace(fmt.Sprint(row[c]))
		if value == "" || value == "<nil>" || len(value) < 4 {
			continue
		}
		hit := map[string]any{"column": c}
		for _, other := range cols {
			lo := strings.ToLower(other)
			if strings.Contains(lo, "user") || strings.Contains(lo, "login") || lo == "name" || lo == "account" {
				if v := strings.TrimSpace(fmt.Sprint(row[other])); v != "" && v != "<nil>" {
					hit["username"] = truncateRunesBytes(v, 200)
					break
				}
			}
		}
		return hit, truncateRunesBytes(value, dbMaxFieldBytes)
	}
	return nil, ""
}

func (t *ToolSet) captureDBCredential(kind, endpoint string, row map[string]any, hit map[string]any, secret string) (db.TaskCredential, bool) {
	if t.creds == nil || t.taskID <= 0 || secret == "" {
		return db.TaskCredential{}, false
	}
	column, _ := hit["column"].(string)
	username, _ := hit["username"].(string)
	if !db.VerifyCredentialInSourceText(fmt.Sprint(row), secret) {
		return db.TaskCredential{}, false
	}
	credKind := "password"
	lower := strings.ToLower(column)
	if strings.Contains(lower, "hash") {
		credKind = "hash"
	} else if strings.Contains(lower, "token") || strings.Contains(lower, "key") {
		credKind = "token"
	}
	stored, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "db", Kind: credKind, Username: username, Endpoint: endpoint,
		Protocol: kind, Health: "unknown",
	}, secret)
	if err != nil {
		return db.TaskCredential{}, false
	}
	return stored, true
}

func queryRows(ctx context.Context, session sqlSession, query string) ([]string, [][]any, error) {
	if strings.TrimSpace(query) == "" {
		return nil, nil, fmt.Errorf("查询为空")
	}
	rows, err := session.QueryContext(ctx, query)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, nil, err
	}
	var out [][]any
	for rows.Next() && len(out) < dbMaxRows {
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return cols, out, err
		}
		out = append(out, values)
	}
	return cols, out, rows.Err()
}

func rowValue(row []any, i int) string {
	if i >= len(row) {
		return ""
	}
	switch v := row[i].(type) {
	case nil:
		return ""
	case []byte:
		return truncateRunesBytes(repairDBText(string(v)), dbMaxFieldBytes)
	case time.Time:
		return v.UTC().Format(time.RFC3339)
	default:
		return truncateRunesBytes(repairDBText(fmt.Sprint(v)), dbMaxFieldBytes)
	}
}

var readOnlySQLLeadingKeywords = map[string]bool{
	"select": true, "show": true, "describe": true, "desc": true, "explain": true, "with": true,
}

// Any data-modifying or DDL keyword is refused at any token position, so a
// writable CTE such as WITH x AS (DELETE ...) SELECT is rejected even though
// its first token is WITH.
var readOnlySQLWriteKeywords = map[string]bool{
	"insert": true, "update": true, "delete": true, "merge": true, "drop": true,
	"alter": true, "create": true, "truncate": true, "grant": true, "revoke": true,
	"replace": true, "call": true, "execute": true, "into": true,
}

func isReadOnlySQL(query string) bool {
	q := strings.TrimSpace(query)
	if q == "" || strings.Contains(q, "--") || strings.Contains(q, "/*") || strings.Contains(q, "#") {
		return false
	}
	trimmed := strings.TrimRight(q, " \t\r\n;")
	if strings.Contains(trimmed, ";") {
		return false
	}
	tokens, ok := sqlWordTokens(trimmed)
	if !ok || len(tokens) == 0 || !readOnlySQLLeadingKeywords[tokens[0]] {
		return false
	}
	for _, token := range tokens {
		if readOnlySQLWriteKeywords[token] {
			return false
		}
	}
	lower := strings.ToLower(trimmed)
	for _, banned := range []string{"load_file", "pg_sleep", "sleep(", "benchmark("} {
		if strings.Contains(lower, banned) {
			return false
		}
	}
	return true
}

// sqlWordTokens returns lower-case identifier tokens outside string literals
// and quoted identifiers. A token is a run of ASCII letters, digits, '_', '$'
// or non-ASCII bytes, so keywords match on whole-token boundaries instead of
// requiring surrounding spaces. Unterminated quotes refuse the statement.
func sqlWordTokens(query string) ([]string, bool) {
	tokens := make([]string, 0, 32)
	for i := 0; i < len(query); {
		c := query[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			next, ok := skipSQLQuoted(query, i, c)
			if !ok {
				return nil, false
			}
			i = next
		case c == '[':
			next, ok := skipSQLBracket(query, i)
			if !ok {
				return nil, false
			}
			i = next
		case sqlWordByte(c):
			start := i
			for i < len(query) && sqlWordByte(query[i]) {
				i++
			}
			tokens = append(tokens, strings.ToLower(query[start:i]))
		default:
			i++
		}
	}
	return tokens, true
}

func sqlWordByte(c byte) bool {
	return c >= 0x80 || c == '_' || c == '$' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func skipSQLQuoted(query string, start int, quote byte) (int, bool) {
	for i := start + 1; i < len(query); i++ {
		switch query[i] {
		case '\\':
			if quote == '\'' || quote == '`' {
				i++
			}
		case quote:
			if i+1 < len(query) && query[i+1] == quote {
				i++
				continue
			}
			return i + 1, true
		}
	}
	return (0), false
}

func skipSQLBracket(query string, start int) (int, bool) {
	for i := start + 1; i < len(query); i++ {
		if query[i] != ']' {
			continue
		}
		if i+1 < len(query) && query[i+1] == ']' {
			i++
			continue
		}
		return i + 1, true
	}
	return (0), false
}

// boundReadOnlyQuery wraps the user query in a bounded derived table so a missing
// LIMIT cannot stream a whole table. MySQL/MSSQL get their dialect-specific TOP.
func boundReadOnlyQuery(query string, limit int, kind string) string {
	q := strings.TrimRight(strings.TrimSpace(query), ";")
	if !strings.HasPrefix(strings.ToLower(q), "select") {
		return q // SHOW/DESCRIBE/EXPLAIN have their own bounded output
	}
	if kind == "mssql" {
		if strings.Contains(strings.ToLower(q), " top ") {
			return fmt.Sprintf("SELECT TOP %d * FROM (%s) t", limit, q)
		}
		return fmt.Sprintf("SELECT TOP %d * FROM (SELECT TOP 5000 * FROM (%s) src) t", limit, q)
	}
	if !strings.Contains(strings.ToLower(q), " limit ") {
		return fmt.Sprintf("SELECT * FROM (%s LIMIT 5000) t LIMIT %d", q, limit)
	}
	return fmt.Sprintf("SELECT * FROM (%s) t LIMIT %d", q, limit)
}

// repairDBText converts legacy CJK/Latin1 bytes to UTF-8. Valid UTF-8 passes
// through; otherwise GB18030 and Latin1 mojibake are tried in order.
func repairDBText(s string) string {
	if s == "" {
		return s
	}
	if utf8.ValidString(s) {
		if cjkCount(s) > 0 || isASCIIString(s) {
			return s
		}
		if recovered, ok := recoverMojibakeUTF8(s); ok {
			return recovered
		}
		return s
	}
	if decoded, ok := decodeWith(s, simplifiedchinese.GB18030.NewDecoder()); ok && utf8.ValidString(decoded) && cjkCount(decoded) > 0 {
		return decoded
	}
	if recovered, ok := recoverMojibakeUTF8(s); ok {
		return recovered
	}
	if raw, ok := encodeLatin1Bytes(s); ok && utf8.ValidString(raw) {
		return raw
	}
	if decoded, ok := decodeWith(s, charmap.ISO8859_1.NewDecoder()); ok && utf8.ValidString(decoded) {
		return decoded
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func isASCIIString(s string) bool {
	for i := range len(s) {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func recoverMojibakeUTF8(s string) (string, bool) {
	if raw, ok := encodeLatin1Bytes(s); ok && utf8.ValidString(raw) && cjkCount(raw) > 0 {
		return raw, true
	}
	if raw, ok := decodeWith(s, charmap.Windows1252.NewEncoder()); ok && utf8.ValidString(raw) && cjkCount(raw) > 0 {
		return raw, true
	}
	if raw, ok := encodeHybridWindows1252Bytes(s); ok && utf8.ValidString(raw) && cjkCount(raw) > 0 {
		return raw, true
	}
	return "", false
}

func encodeLatin1Bytes(s string) (string, bool) {
	runes := []rune(s)
	out := make([]byte, 0, len(runes))
	for _, r := range runes {
		if r > 255 {
			return "", false
		}
		out = append(out, byte(r))
	}
	return string(out), true
}

func encodeHybridWindows1252Bytes(s string) (string, bool) {
	runes := []rune(s)
	out := make([]byte, 0, len(runes))
	for _, r := range runes {
		if r <= 255 {
			out = append(out, byte(r))
			continue
		}
		b, ok := charmap.Windows1252.EncodeRune(r)
		if !ok {
			return "", false
		}
		out = append(out, b)
	}
	return string(out), true
}

func decodeWith(s string, tr transform.Transformer) (string, bool) {
	out, _, err := transform.String(tr, s)
	if err != nil {
		return "", false
	}
	return out, true
}

func cjkCount(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x4E00 && r <= 0x9FFF {
			n++
		}
	}
	return n
}

// driverAuthRejection maps explicit driver error types and protocol codes onto
// authentication rejection or permission classes. Free text is never used:
// "authentication" also appears in configuration and transport failures, and a
// wrong escalation opens the credential breaker for an unproven rejection.
func driverAuthRejection(err error) (kind, message string, ok bool) {
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		switch mysqlErr.Number {
		case 1045, 1698, 1862, 3118:
			return "auth_fail", "认证失败", true
		case 1044:
			return "permission_denied", "权限不足", true
		}
		return "", "", false
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "28P01":
			return "auth_fail", "认证失败", true
		case "3D000":
			return "parameter", "目标或查询参数无效", true
		case "42501":
			return "permission_denied", "权限不足", true
		}
		return "", "", false
	}
	var serverErr mssql.Error
	if errors.As(err, &serverErr) {
		switch serverErr.Number {
		case 18452, 18456, 18470:
			return "auth_fail", "认证失败", true
		case 4060:
			return "permission_denied", "权限不足", true
		}
		return "", "", false
	}
	switch {
	case redis.HasErrorPrefix(err, "WRONGPASS"), redis.HasErrorPrefix(err, "NOAUTH"):
		return "auth_fail", "认证失败", true
	case redis.HasErrorPrefix(err, "NOPERM"):
		return "permission_denied", "权限不足", true
	}
	return "", "", false
}

// dbErrorCategory returns the driver-level category and the user-facing message
// in one place so the two never drift. These are the database driver's own
// names (auth_fail/net_err/protocol/query_err); every consumer that persists or
// aggregates the kind passes it through db.NormalizeToolErrorKind, which maps
// them onto the activity.metadata.error_kind vocabulary.
func dbErrorCategory(err error) (kind, message string) {
	if err == nil {
		return "", ""
	}
	var windows *windowsAuthError
	if errors.As(err, &windows) {
		// SMB/WinRM握手失败的结论由协议状态码或 HTTP结果决定，不再从错误
		//文本猜类别；Detail只陈述可观测事实，不回传凭据。
		return windows.Kind, windows.Detail
	}
	if kind, message, ok := driverAuthRejection(err); ok {
		return kind, message
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "permission denied"),
		strings.Contains(lower, "command denied"),
		strings.Contains(lower, "insufficient privilege"),
		strings.Contains(lower, "not authorized"):
		return "permission_denied", "权限不足"
	case strings.Contains(lower, "unknown database"),
		strings.Contains(lower, "does not exist"),
		strings.Contains(lower, "invalid catalog name"),
		strings.Contains(lower, "database name"),
		strings.Contains(lower, "syntax error"),
		strings.Contains(lower, "you have an error in your sql syntax"),
		strings.Contains(lower, "unterminated"):
		return "parameter", "目标或查询参数无效"
	case strings.Contains(lower, "timeout"),
		strings.Contains(lower, "deadline exceeded"):
		return "net_err", "连接或查询超时"
	case strings.Contains(lower, "connection refused"),
		strings.Contains(lower, "no route to host"),
		strings.Contains(lower, "i/o timeout"),
		strings.Contains(lower, "network is unreachable"),
		strings.Contains(lower, "no such host"),
		strings.Contains(lower, "connection reset"),
		strings.Contains(lower, "broken pipe"):
		return "net_err", "网络不可达"
	case strings.Contains(lower, "tls"),
		strings.Contains(lower, "handshake"),
		strings.Contains(lower, "protocol"):
		return "protocol", "协议或 TLS 协商失败"
	default:
		return "query_err", "数据库操作失败"
	}
}

// dbPostAuthError marks a failure that happened after a successful Ping, which
// already proves the credential authenticated. Query and permission errors must
// not be counted as authentication rejections or transport failures.
type dbPostAuthError struct{ err error }

func (e *dbPostAuthError) Error() string { return e.err.Error() }
func (e *dbPostAuthError) Unwrap() error { return e.err }

func postAuthError(err error) error {
	if err == nil {
		return nil
	}
	return &dbPostAuthError{err: err}
}

// dbLocalError marks a caller-parameter or local tool rejection that never
// reached the target. It is reported as a parameter error and creates no
// authentication attempt.
type dbLocalError struct{ err error }

func (e *dbLocalError) Error() string { return e.err.Error() }
func (e *dbLocalError) Unwrap() error { return e.err }

func localDBError(err error) error {
	if err == nil {
		return nil
	}
	return &dbLocalError{err: err}
}

func (t *ToolSet) dbInspectWindows(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, kind, username, password string, insecureTLS bool) (map[string]any, error) {
	if strings.TrimSpace(username) == "" {
		return nil, localDBError(fmt.Errorf("%s认证需要 username（域账号可写 DOMAIN\\user或 user@domain）", kind))
	}
	if strings.TrimSpace(password) == "" {
		return nil, localDBError(fmt.Errorf("%s认证需要口令；哈希与证书凭据不支持", kind))
	}
	out, err := windowsAuthenticate(ctx, dial, host, port, kind, username, password, insecureTLS)
	if err != nil {
		return nil, err
	}
	out["kind"] = kind
	out["mode"] = "ping"
	out["connected"] = true
	return out, nil
}

// classifyDBAttempt maps one database run failure onto the authentication
// matrix. A post-Ping failure is an established authentication; otherwise the
// error class decides, and ambiguous classes stay unknown.
func classifyDBAttempt(err error) (status, errorKind string) {
	// Ping succeeded before this error, so the credential authenticated even if
	// the wrapped failure also looks like a local or transport error.
	var post *dbPostAuthError
	if errors.As(err, &post) {
		return db.AttemptOK, ""
	}
	var local *dbLocalError
	if errors.As(err, &local) {
		return "", ""
	}
	switch db.NormalizeToolErrorKind(classifyDBErrorKind(err)) {
	case db.ToolErrorAuthRejected:
		return db.AttemptFail, db.AttemptErrorAuthRejected
	case db.ToolErrorTransport:
		return db.AttemptNetErr, db.AttemptErrorTransport
	case db.ToolErrorPermissionDenied:
		return db.AttemptUnknown, db.AttemptErrorPermission
	case db.ToolErrorParameter:
		return db.AttemptUnknown, db.AttemptErrorParameter
	case db.ToolErrorTargetDenied:
		// dbErrorCategory's protocol/TLS class: the target did not complete the
		// exchange, which the matrix has always recorded as a target denial.
		return db.AttemptUnknown, db.AttemptErrorTargetDenied
	default:
		return db.AttemptUnknown, db.AttemptErrorUnknown
	}
}

// classifyDBErrorKind maps a driver error onto the stable machine-readable
// categories used by logs, the attempt matrix and callers.
func classifyDBErrorKind(err error) string {
	kind, _ := dbErrorCategory(err)
	return kind
}

func classifyDBError(err error) string {
	_, message := dbErrorCategory(err)
	return message
}

// dbInspectRedis only issues bounded read commands.
func (t *ToolSet) dbInspectRedis(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, limit int, ref string) (map[string]any, error) {
	dbIndex := 0
	if strings.TrimSpace(database) != "" {
		n, err := strconv.Atoi(strings.TrimSpace(database))
		if err != nil || n < 0 || n > 15 {
			return nil, localDBError(fmt.Errorf("redis database 必须是 0-15 的整数"))
		}
		dbIndex = n
	}
	// MaxRetries=-1 disables automatic command retries: one reserved attempt
	// must cover at most one authentication. The pinned Conn keeps every later
	// command on the connection that authenticated; a broken socket fails the
	// call instead of silently reconnecting and authenticating again.
	client := redis.NewClient(&redis.Options{
		Addr: net.JoinHostPort(host, strconv.Itoa(port)), Username: username, Password: password, DB: dbIndex,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, network, addr)
		},
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxRetries: -1,
	})
	defer client.Close()
	conn := client.Conn()
	defer conn.Close()
	out := map[string]any{"kind": "redis", "mode": mode, "ref": ref}
	if err := conn.Ping(ctx).Err(); err != nil {
		return nil, err
	}
	out["connected"] = true
	info, _ := conn.Info(ctx, "server").Result()
	if v := redisInfoValue(info, "redis_version"); v != "" {
		out["version"] = v
	}
	switch mode {
	case "ping":
		return out, nil
	case "schema", "secrets":
		cursor := uint64(0)
		typeCounts := map[string]int{}
		keys := make([]string, 0, 200)
		for len(keys) < 200 {
			batch, next, err := conn.Scan(ctx, cursor, "*", 100).Result()
			if err != nil {
				return nil, postAuthError(err)
			}
			for _, key := range batch {
				if len(keys) >= 200 {
					break
				}
				keys = append(keys, key)
				tp, _ := conn.Type(ctx, key).Result()
				typeCounts[tp]++
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
		out["key_sample"] = keys
		out["type_counts"] = typeCounts
		dbsize, _ := conn.DBSize(ctx).Result()
		out["dbsize"] = dbsize
		if mode == "secrets" {
			hits, captured := t.scanRedisSecrets(ctx, conn, keys, net.JoinHostPort(host, strconv.Itoa(port)))
			out["hits"] = hits
			out["captured_credentials"] = captured
		}
		return out, nil
	case "query":
		result, err := runRedisReadOnly(ctx, conn, query, limit, ref, out)
		return result, postAuthError(err)
	default:
		// Unreachable after validateDBInspectRequest; Ping already authenticated.
		return nil, fmt.Errorf("mode 必须是 ping、schema、secrets 或 query")
	}
}

// parseRedisReadOnlyQuery validates the bounded read-command allow list. The
// same parser runs before connecting and again when the command executes, so a
// forbidden command can never be rejected only after Ping authenticated.
func parseRedisReadOnlyQuery(query string) (string, []string, error) {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return "", nil, fmt.Errorf("redis 查询为空")
	}
	cmd := strings.ToUpper(fields[0])
	switch cmd {
	case "PING", "INFO", "DBSIZE", "SCAN":
	case "TYPE":
		if len(fields) < 2 {
			return "", nil, fmt.Errorf("TYPE 需要 key")
		}
	case "GETRANGE":
		if len(fields) < 4 {
			return "", nil, fmt.Errorf("GETRANGE 需要 key start end")
		}
	case "HSCAN":
		if len(fields) < 2 {
			return "", nil, fmt.Errorf("HSCAN 需要 key")
		}
	case "HGETALL":
		return "", nil, fmt.Errorf("禁止 HGETALL；改用 SCAN + HSCAN 有界读取")
	default:
		return "", nil, fmt.Errorf("redis 只允许 PING/INFO/DBSIZE/SCAN/TYPE/GETRANGE/HSCAN 这些只读有界命令")
	}
	return cmd, fields, nil
}

func runRedisReadOnly(ctx context.Context, client *redis.Conn, query string, limit int, ref string, out map[string]any) (map[string]any, error) {
	cmd, fields, err := parseRedisReadOnlyQuery(query)
	if err != nil {
		return nil, err
	}
	switch cmd {
	case "PING":
		v, err := client.Ping(ctx).Result()
		out["result"] = repairDBText(v)
		return out, err
	case "INFO":
		v, err := client.Info(ctx).Result()
		out["result"] = truncateRunesBytes(repairDBText(v), 16<<10)
		return out, err
	case "DBSIZE":
		v, err := client.DBSize(ctx).Result()
		out["result"] = v
		return out, err
	case "SCAN":
		cursor := uint64(0)
		pattern := "*"
		if len(fields) > 1 {
			cursor, _ = strconv.ParseUint(fields[1], 10, 64)
		}
		if len(fields) > 3 && strings.EqualFold(fields[2], "MATCH") {
			pattern = fields[3]
		}
		keys, next, err := client.Scan(ctx, cursor, pattern, int64(limit)).Result()
		out["keys"] = keys
		out["next_cursor"] = next
		return out, err
	case "TYPE":
		v, err := client.Type(ctx, fields[1]).Result()
		out["result"] = v
		return out, err
	case "GETRANGE":
		start, _ := strconv.Atoi(fields[2])
		end, _ := strconv.Atoi(fields[3])
		if end-start > 8192 {
			end = start + 8192
		}
		v, err := client.GetRange(ctx, fields[1], int64(start), int64(end)).Result()
		out["result"] = truncateRunesBytes(repairDBText(v), dbMaxFieldBytes)
		out["ref"] = ref
		return out, err
	case "HSCAN":
		entries, _, err := client.HScan(ctx, fields[1], 0, "*", int64(limit)).Result()
		pairs := make([]map[string]string, 0, len(entries)/2)
		for i := 0; i+1 < len(entries); i += 2 {
			pairs = append(pairs, map[string]string{
				"field": truncateRunesBytes(repairDBText(entries[i]), 512),
				"value": truncateRunesBytes(repairDBText(entries[i+1]), dbMaxFieldBytes),
			})
		}
		out["result"] = pairs
		return out, err
	default:
		// Unreachable: parseRedisReadOnlyQuery already rejected every other
		// command before the connection was opened.
		return nil, fmt.Errorf("redis 只允许 PING/INFO/DBSIZE/SCAN/TYPE/GETRANGE/HSCAN 这些只读有界命令")
	}
}

func redisInfoValue(info, key string) string {
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, key+":") {
			return strings.TrimSpace(strings.TrimPrefix(line, key+":"))
		}
	}
	return ""
}

func (t *ToolSet) scanRedisSecrets(ctx context.Context, client *redis.Conn, keys []string, endpoint string) ([]map[string]any, int) {
	hits := make([]map[string]any, 0, 12)
	captured := 0
	for _, key := range keys {
		if len(hits) >= 12 {
			break
		}
		lower := strings.ToLower(key)
		interesting := strings.Contains(lower, "pass") || strings.Contains(lower, "secret") ||
			strings.Contains(lower, "token") || strings.Contains(lower, "cred") || strings.Contains(lower, "key")
		tp, err := client.Type(ctx, key).Result()
		if err != nil {
			continue
		}
		switch tp {
		case "string":
			value, _ := client.GetRange(ctx, key, 0, 4096).Result()
			if interesting || looksLikeSecretValue(value) {
				hit := map[string]any{"key": key}
				if stored, ok := t.captureRedisCredential(endpoint, key, repairDBText(value)); ok {
					captured++
					hit["credential_id"] = stored.ID
					hit["secret_hint"] = stored.SecretHint
				} else {
					hit["captured"] = false
				}
				hits = append(hits, hit)
			}
		case "hash":
			entries, _, err := client.HScan(ctx, key, 0, "*", 100).Result()
			if err != nil {
				continue
			}
			for i := 0; i+1 < len(entries); i += 2 {
				field := strings.ToLower(entries[i])
				if !sensitiveColumn(field) && !interesting {
					continue
				}
				hit := map[string]any{"key": key, "field": entries[i]}
				if stored, ok := t.captureRedisCredential(endpoint, key+"/"+entries[i], repairDBText(entries[i+1])); ok {
					captured++
					hit["credential_id"] = stored.ID
					hit["secret_hint"] = stored.SecretHint
				} else {
					hit["captured"] = false
				}
				hits = append(hits, hit)
				if len(hits) >= 12 {
					break
				}
			}
		}
	}
	return hits, captured
}

func (t *ToolSet) captureRedisCredential(endpoint, name, secret string) (db.TaskCredential, bool) {
	if t.creds == nil || t.taskID <= 0 || strings.TrimSpace(secret) == "" {
		return db.TaskCredential{}, false
	}
	if !db.VerifyCredentialInSourceText(secret, secret) {
		return db.TaskCredential{}, false
	}
	kind := "password"
	if strings.Contains(strings.ToLower(name), "token") || strings.Contains(strings.ToLower(name), "key") {
		kind = "token"
	}
	stored, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "redis", Kind: kind, Username: "", Endpoint: endpoint, Protocol: "redis", Health: "unknown",
	}, secret)
	if err != nil {
		return db.TaskCredential{}, false
	}
	return stored, true
}

func looksLikeSecretValue(v string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 8 || len(v) > 4096 {
		return false
	}
	for _, token := range []string{"password", "passwd", "pwd", "secret", "token", "apikey", "api_key"} {
		if strings.Contains(strings.ToLower(v), token) {
			return true
		}
	}
	return false
}

func truncateRunesBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
