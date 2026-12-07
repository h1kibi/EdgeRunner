package agent

import (
	"context"
	"database/sql"
	"encoding/json"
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

func (t *ToolSet) dbInspect() actool.CoreTool {
	return writeTool("db_inspect",
		"纯 Go 直连 mysql / postgres / mssql / redis，验证连通与认证，列出库表摘要，定位口令、哈希、令牌与连接串线索，或执行只读查询。默认只读，单次最多 200 行、单字段 2KB，敏感采样包在有界子查询内；文本结果做 UTF-8/GB18030/Latin1 乱码修复后再匹配证据。redis 只允许 PING/INFO/DBSIZE/SCAN/TYPE/GETRANGE/HSCAN 有界读取，禁止 HGETALL。返回结构化引用 db:<id>。",
		obj(map[string]any{
			"kind":          map[string]any{"type": "string", "enum": []string{"mysql", "postgres", "mssql", "redis"}, "description": "数据库类型"},
			"host":          str("数据库主机"),
			"port":          intp("端口；缺省按类型 3306/5432/1433/6379"),
			"database":      str("数据库名（redis 用数字 DB 序号，缺省 0）"),
			"username":      str("用户名"),
			"credential_id": idp("任务账本凭据 id"),
			"password":      str("密码（可选，优先 credential_id）"),
			"pivot":         str("跳板名称（可选）"),
			"mode":          map[string]any{"type": "string", "enum": []string{"ping", "schema", "secrets", "query"}, "description": "操作模式，默认 ping"},
			"query":         str("只读 SQL（mode=query）或 redis 单条读取命令"),
			"limit":         intp("返回行数上限，默认 20，最大 200"),
		}, "kind", "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Kind         string `json:"kind"`
				Host         string `json:"host"`
				Port         int    `json:"port"`
				Database     string `json:"database"`
				Username     string `json:"username"`
				CredentialID int64  `json:"credential_id"`
				Password     string `json:"password"`
				Pivot        string `json:"pivot"`
				Mode         string `json:"mode"`
				Query        string `json:"query"`
				Limit        int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("db_inspect 参数不是合法 JSON：" + err.Error()), nil
			}
			kind := strings.ToLower(strings.TrimSpace(a.Kind))
			defaultPort := map[string]int{"mysql": 3306, "postgres": 5432, "mssql": 1433, "redis": 6379}[kind]
			if defaultPort == 0 {
				return actool.Errorf("kind 必须是 mysql、postgres、mssql 或 redis"), nil
			}
			host, port, err := hostPort(a.Host, a.Port, defaultPort)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			mode := strings.ToLower(strings.TrimSpace(a.Mode))
			if mode == "" {
				mode = "ping"
			}
			password := a.Password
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
				secret, _, derr := t.creds.Decrypt(t.taskID, a.CredentialID)
				if derr != nil {
					return actool.Errorf("解密凭据失败：" + derr.Error()), nil
				}
				password = secret
			}
			pivotName := strings.TrimSpace(a.Pivot)
			pivotEpoch := t.pivotInstanceEpoch(pivotName)
			if err := t.checkEgress(pivotName, host, port, kind+"://"+host+":"+strconv.Itoa(port)); err != nil {
				t.recordCredentialOutcome(a.CredentialID, host, port, kind, db.AttemptNetErr, err.Error())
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
			dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
				return t.dialTarget(ctx, pivotName, network, addr)
			}
			runCtx, cancel := context.WithTimeout(ctx, dbStatementLimit+20*time.Second)
			defer cancel()

			var out map[string]any
			var runErr error
			switch kind {
			case "mysql":
				out, runErr = t.dbInspectMySQL(runCtx, dial, host, port, a.Database, a.Username, password, mode, a.Query, limit, ref)
			case "postgres":
				out, runErr = t.dbInspectPostgres(runCtx, dial, host, port, a.Database, a.Username, password, mode, a.Query, limit, ref)
			case "mssql":
				out, runErr = t.dbInspectMSSQL(runCtx, dial, host, port, a.Database, a.Username, password, mode, a.Query, limit, ref)
			case "redis":
				out, runErr = t.dbInspectRedis(runCtx, dial, host, port, a.Database, a.Username, password, mode, a.Query, limit, ref)
			}
			if a.CredentialID > 0 {
				status := db.AttemptOK
				detail := ""
				if runErr != nil {
					status = db.AttemptNetErr
					detail = classifyDBError(runErr)
					if looksLikeAuthFailure(runErr) {
						status = db.AttemptFail
					}
				}
				t.recordCredentialOutcome(a.CredentialID, host, port, kind, status, detail)
				if runErr == nil {
					out["credential_health"] = "ok"
				}
			}
			if runErr != nil {
				result, err := jsonResult(map[string]any{
					"ref": ref, "kind": kind, "host": host, "port": port,
					"error_kind": classifyDBErrorKind(runErr),
					"error":      classifyDBError(runErr),
				})
				result.IsError = true
				return result, err
			}
			if _, regErr := t.registerDBInspectTarget(kind, host, port, pivotName, pivotEpoch); regErr != nil {
				log.Printf("[db_inspect] 登记目标资产失败 task_id=%d pivot=%q host=%s port=%d: %v",
					t.taskID, pivotName, host, port, regErr)
			}
			out["ref"] = ref
			return jsonResult(out)
		})
}

// registerDBInspectTarget records a target that answered through a pivot. The
// asset binding uses the live session epoch so a same-name older foothold row
// cannot claim it. Registration errors are returned for logging only.
func (t *ToolSet) registerDBInspectTarget(kind, host string, port int, pivotName string, pivotEpoch int64) (int64, error) {
	pivotName = strings.TrimSpace(pivotName)
	if pivotName == "" || t.as == nil || t.taskID <= 0 {
		return 0, nil
	}
	zone, viaAssetID, viaFootholdID := t.footholdZone(pivotName, pivotEpoch)
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return t.as.UpsertIP(db.UpsertIPReq{
			IP: ip.String(), OpenPorts: []db.PortService{{Port: port, Service: kind}},
			TaskID: t.taskID, NetworkZone: zone,
			ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
		})
	}
	return t.as.UpsertOtherService(db.UpsertOtherServiceReq{
		Domain: host, Port: port, ServiceName: kind,
		TaskID: t.taskID, NetworkZone: zone,
		ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
	})
}

func dbInspectRef(kind, host string, port int, database string) string {
	sum := sha256Hex([]byte(kind + "|" + host + "|" + strconv.Itoa(port) + "|" + database))
	return "db:" + sum[:16]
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
		return nil, err
	}
	sqlDB := sql.OpenDB(connector)
	defer sqlDB.Close()
	return t.runSQLInspect(ctx, sqlDB, "mysql", mode, query, limit, ref, func(ctx context.Context, q string) ([]string, [][]any, error) {
		return queryRows(ctx, sqlDB, q)
	})
}

func (t *ToolSet) dbInspectPostgres(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, limit int, ref string) (map[string]any, error) {
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=prefer connect_timeout=10",
		pgQuote(host), port, pgQuote(database), pgQuote(username), pgQuote(password))
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return dial(ctx, network, addr)
	}
	sqlDB := stdlib.OpenDB(*cfg)
	defer sqlDB.Close()
	return t.runSQLInspect(ctx, sqlDB, "postgres", mode, query, limit, ref, func(ctx context.Context, q string) ([]string, [][]any, error) {
		if _, err := sqlDB.ExecContext(ctx, "SET statement_timeout = '"+strconv.Itoa(int(dbStatementLimit/time.Millisecond))+"ms'"); err != nil {
			return nil, nil, err
		}
		return queryRows(ctx, sqlDB, q)
	})
}

func pgQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "''") + "'"
}

func (t *ToolSet) dbInspectMSSQL(ctx context.Context, dial func(context.Context, string, string) (net.Conn, error), host string, port int, database, username, password, mode, query string, limit int, ref string) (map[string]any, error) {
	base := "sqlserver://" + urlUser(username) + ":" + urlUser(password) + "@" + net.JoinHostPort(host, strconv.Itoa(port))
	if database != "" {
		base += "?database=" + database
	}
	open := func(dsn string) (*sql.DB, error) {
		connector, err := mssql.NewConnector(dsn)
		if err != nil {
			return nil, err
		}
		connector.Dialer = mssqlDial(dial)
		return sql.OpenDB(connector), nil
	}
	sqlDB, err := open(base + "&encrypt=disable")
	if err == nil {
		pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = sqlDB.PingContext(pingCtx)
		cancel()
		if err != nil {
			sqlDB.Close()
			sqlDB = nil
		}
	}
	if sqlDB == nil {
		// 老版本 SQL Server 不接受 encrypt=disable 的握手参数，退回 false + TLS 1.0。
		sqlDB, err = open(base + "&encrypt=false&tlsmin=1.0")
		if err != nil {
			return nil, err
		}
	}
	defer sqlDB.Close()
	return t.runSQLInspect(ctx, sqlDB, "mssql", mode, query, limit, ref, func(ctx context.Context, q string) ([]string, [][]any, error) {
		_, _ = sqlDB.ExecContext(ctx, "SET LOCK_TIMEOUT 15000")
		return queryRows(ctx, sqlDB, q)
	})
}

func urlUser(v string) string {
	replacer := strings.NewReplacer("%", "%25", ":", "%3A", "@", "%40", "/", "%2F", "?", "%3F", "&", "%26", "#", "%23", " ", "%20")
	return replacer.Replace(v)
}

type mssqlDial func(context.Context, string, string) (net.Conn, error)

func (d mssqlDial) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return d(ctx, network, addr)
}

// runSQLInspect drives the shared ping/schema/secrets/query flow over a
// database/sql handle.
func (t *ToolSet) runSQLInspect(ctx context.Context, sqlDB *sql.DB, kind, mode, query string, limit int, ref string, exec func(context.Context, string) ([]string, [][]any, error)) (map[string]any, error) {
	out := map[string]any{"kind": kind, "mode": mode, "ref": ref}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	err := sqlDB.PingContext(pingCtx)
	cancel()
	if err != nil {
		return nil, err
	}
	out["connected"] = true
	if v := sqlDB.QueryRowContext(ctx, versionQuery(kind)); v != nil {
		var version sql.NullString
		if v.Scan(&version) == nil && version.Valid {
			out["version"] = repairDBText(version.String)
		}
	}
	switch mode {
	case "ping":
		return out, nil
	case "schema":
		rows, err := schemaRows(ctx, sqlDB, kind)
		if err != nil {
			return nil, err
		}
		out["schema"] = rows
		return out, nil
	case "query":
		if !isReadOnlySQL(query) {
			return nil, fmt.Errorf("只允许单条只读查询（SELECT/SHOW/DESCRIBE/EXPLAIN/WITH），拒绝写语句与多语句")
		}
		bounded := boundReadOnlyQuery(query, limit, kind)
		cols, data, err := exec(ctx, bounded)
		if err != nil {
			return nil, err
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
		tables, err := secretCandidateTables(ctx, sqlDB, kind, 20)
		if err != nil {
			return nil, err
		}
		out["candidate_tables"] = tables
		hits, captured := t.scanSQLSecrets(ctx, sqlDB, kind, tables, exec, ref)
		out["hits"] = hits
		out["captured_credentials"] = captured
		return out, nil
	default:
		return nil, fmt.Errorf("mode 必须是 ping、schema、secrets 或 query")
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

func schemaRows(ctx context.Context, sqlDB *sql.DB, kind string) ([]map[string]any, error) {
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
	cols, data, err := queryRows(ctx, sqlDB, query)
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

func secretCandidateTables(ctx context.Context, sqlDB *sql.DB, kind string, limit int) ([]string, error) {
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
	_, data, err := queryRows(ctx, sqlDB, query)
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

func (t *ToolSet) scanSQLSecrets(ctx context.Context, sqlDB *sql.DB, kind string, tables []string, exec func(context.Context, string) ([]string, [][]any, error), ref string) ([]map[string]any, int) {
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
			if hit := sensitiveHit(cols, m); hit != nil {
				hits = append(hits, hit)
				if t.captureDBCredential(kind, ref, cols, m, hit) {
					captured++
				}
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

func sensitiveHit(cols []string, row map[string]any) map[string]any {
	for _, c := range cols {
		if !sensitiveColumn(c) {
			continue
		}
		value := strings.TrimSpace(fmt.Sprint(row[c]))
		if value == "" || value == "<nil>" || len(value) < 4 {
			continue
		}
		hit := map[string]any{"column": c, "value": truncateRunesBytes(value, dbMaxFieldBytes)}
		for _, other := range cols {
			lo := strings.ToLower(other)
			if strings.Contains(lo, "user") || strings.Contains(lo, "login") || lo == "name" || lo == "account" {
				if v := strings.TrimSpace(fmt.Sprint(row[other])); v != "" && v != "<nil>" {
					hit["username"] = truncateRunesBytes(v, 200)
					break
				}
			}
		}
		return hit
	}
	return nil
}

func (t *ToolSet) captureDBCredential(kind, ref string, cols []string, row map[string]any, hit map[string]any) bool {
	if t.creds == nil || t.taskID <= 0 {
		return false
	}
	secret, _ := hit["value"].(string)
	column, _ := hit["column"].(string)
	username, _ := hit["username"].(string)
	if secret == "" || !db.VerifyCredentialInSourceText(fmt.Sprint(row), secret) {
		return false
	}
	credKind := "password"
	lower := strings.ToLower(column)
	if strings.Contains(lower, "hash") {
		credKind = "hash"
	} else if strings.Contains(lower, "token") || strings.Contains(lower, "key") {
		credKind = "token"
	}
	_, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "db", Kind: credKind, Username: username, Endpoint: ref,
		Protocol: kind, Health: "unknown",
	}, secret)
	return err == nil
}

func queryRows(ctx context.Context, sqlDB *sql.DB, query string) ([]string, [][]any, error) {
	if strings.TrimSpace(query) == "" {
		return nil, nil, fmt.Errorf("查询为空")
	}
	rows, err := sqlDB.QueryContext(ctx, query)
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

// isReadOnlySQL accepts one read-only statement. Comments, stacked statements and
// any DDL/DML keyword are refused deterministically.
func isReadOnlySQL(query string) bool {
	q := strings.TrimSpace(query)
	if q == "" || strings.Contains(q, "--") || strings.Contains(q, "/*") || strings.Contains(q, "#") {
		return false
	}
	trimmed := strings.TrimRight(q, " \t\r\n;")
	if strings.Contains(trimmed, ";") {
		return false
	}
	fields := strings.Fields(strings.ToLower(trimmed))
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "select", "show", "describe", "desc", "explain", "with":
	default:
		return false
	}
	for _, banned := range []string{
		" insert ", " update ", " delete ", " drop ", " alter ", " create ", " truncate ",
		" grant ", " revoke ", " replace ", " call ", " execute ", " merge ", " for update",
		" into outfile", " into dumpfile", " load_file", " pg_sleep", " sleep(", " benchmark(",
	} {
		if strings.Contains(" "+trimmed+" ", banned) {
			return false
		}
	}
	return true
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

// dbErrorCategory returns the stable machine-readable kind and the user-facing
// category in one place so the two never drift.
func dbErrorCategory(err error) (kind, message string) {
	if err == nil {
		return "", ""
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "access denied"),
		strings.Contains(lower, "password authentication failed"),
		strings.Contains(lower, "login failed"),
		strings.Contains(lower, "authentication"),
		strings.Contains(lower, "wrongpass"),
		strings.Contains(lower, "no auth"):
		return "auth_fail", "认证失败"
	case strings.Contains(lower, "timeout"),
		strings.Contains(lower, "deadline exceeded"):
		return "net_err", "连接或查询超时"
	case strings.Contains(lower, "connection refused"),
		strings.Contains(lower, "no route to host"),
		strings.Contains(lower, "i/o timeout"),
		strings.Contains(lower, "network is unreachable"):
		return "net_err", "网络不可达"
	default:
		return "query_err", "数据库操作失败"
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
			return nil, fmt.Errorf("redis database 必须是 0-15 的整数")
		}
		dbIndex = n
	}
	client := redis.NewClient(&redis.Options{
		Addr: net.JoinHostPort(host, strconv.Itoa(port)), Username: username, Password: password, DB: dbIndex,
		Dialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dial(ctx, network, addr)
		},
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
	})
	defer client.Close()
	out := map[string]any{"kind": "redis", "mode": mode, "ref": ref}
	if err := client.Ping(ctx).Err(); err != nil {
		return nil, err
	}
	out["connected"] = true
	info, _ := client.Info(ctx, "server").Result()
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
			batch, next, err := client.Scan(ctx, cursor, "*", 100).Result()
			if err != nil {
				return nil, err
			}
			for _, key := range batch {
				if len(keys) >= 200 {
					break
				}
				keys = append(keys, key)
				tp, _ := client.Type(ctx, key).Result()
				typeCounts[tp]++
			}
			cursor = next
			if cursor == 0 {
				break
			}
		}
		out["key_sample"] = keys
		out["type_counts"] = typeCounts
		dbsize, _ := client.DBSize(ctx).Result()
		out["dbsize"] = dbsize
		if mode == "secrets" {
			hits, captured := t.scanRedisSecrets(ctx, client, keys, ref)
			out["hits"] = hits
			out["captured_credentials"] = captured
		}
		return out, nil
	case "query":
		return runRedisReadOnly(ctx, client, query, limit, ref, out)
	default:
		return nil, fmt.Errorf("mode 必须是 ping、schema、secrets 或 query")
	}
}

func runRedisReadOnly(ctx context.Context, client *redis.Client, query string, limit int, ref string, out map[string]any) (map[string]any, error) {
	fields := strings.Fields(strings.TrimSpace(query))
	if len(fields) == 0 {
		return nil, fmt.Errorf("redis 查询为空")
	}
	cmd := strings.ToUpper(fields[0])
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
		if len(fields) < 2 {
			return nil, fmt.Errorf("TYPE 需要 key")
		}
		v, err := client.Type(ctx, fields[1]).Result()
		out["result"] = v
		return out, err
	case "GETRANGE":
		if len(fields) < 4 {
			return nil, fmt.Errorf("GETRANGE 需要 key start end")
		}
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
		if len(fields) < 2 {
			return nil, fmt.Errorf("HSCAN 需要 key")
		}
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
	case "HGETALL":
		return nil, fmt.Errorf("禁止 HGETALL；改用 SCAN + HSCAN 有界读取")
	default:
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

func (t *ToolSet) scanRedisSecrets(ctx context.Context, client *redis.Client, keys []string, ref string) ([]map[string]any, int) {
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
				hit := map[string]any{"key": key, "value": truncateRunesBytes(repairDBText(value), dbMaxFieldBytes)}
				hits = append(hits, hit)
				if t.captureRedisCredential(ref, key, repairDBText(value)) {
					captured++
				}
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
				hit := map[string]any{"key": key, "field": entries[i], "value": truncateRunesBytes(repairDBText(entries[i+1]), dbMaxFieldBytes)}
				hits = append(hits, hit)
				if t.captureRedisCredential(ref, key+"/"+entries[i], repairDBText(entries[i+1])) {
					captured++
				}
				if len(hits) >= 12 {
					break
				}
			}
		}
	}
	return hits, captured
}

func (t *ToolSet) captureRedisCredential(ref, name, secret string) bool {
	if t.creds == nil || t.taskID <= 0 || strings.TrimSpace(secret) == "" {
		return false
	}
	if !db.VerifyCredentialInSourceText(secret, secret) {
		return false
	}
	kind := "password"
	if strings.Contains(strings.ToLower(name), "token") || strings.Contains(strings.ToLower(name), "key") {
		kind = "token"
	}
	_, err := t.creds.StoreCandidate(t.taskID, db.TaskCredential{
		Role: "redis", Kind: kind, Username: "", Endpoint: ref, Protocol: "redis", Health: "unknown",
	}, secret)
	return err == nil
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
