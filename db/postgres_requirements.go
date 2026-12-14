package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

const credentialIdentityCollation = "und-x-icu"

const credentialIdentityPostgresGuidance = `EdgeRunner 的凭据身份预算要求 PostgreSQL 16 及以上、编译时启用 ICU（--with-icu），且数据库 server_encoding 为 UTF8。官方 postgres:16-alpine 与 postgres:16 镜像满足；自编译或最小化发行包请确认 pg_config --configure 输出包含 --with-icu。检查 SQL：SELECT collprovider FROM pg_collation WHERE oid=to_regcollation('und-x-icu'); 期望 i；SHOW server_encoding; 期望 UTF8。缺少 ICU 时项目不会退回数据库默认排序规则或连接 locale，否则同一登录身份会落入不同预算单元格。`

func checkCredentialIdentityServerEncoding(encoding string) error {
	if encoding == "UTF8" {
		return nil
	}
	return fmt.Errorf("EdgeRunner 要求 PostgreSQL server_encoding=UTF8，当前为 %q。请用 UTF8 重建数据库（CREATE DATABASE ... ENCODING 'UTF8' TEMPLATE template0）后再启动；非 UTF8 数据库无法与 Go 端按同一 Unicode 码点比较登录身份。", encoding)
}

func credentialIdentityCollationError(name, provider, locale string) error {
	var state string
	switch {
	case provider == "":
		state = "不存在"
	case provider != "i":
		state = fmt.Sprintf("存在但不是 ICU 排序规则（collprovider=%q）", provider)
	default:
		state = fmt.Sprintf("存在但不是 root Unicode 排序规则（locale=%q）", locale)
	}
	return fmt.Errorf("PostgreSQL 排序规则 %q %s。%s", name, state, credentialIdentityPostgresGuidance)
}

func checkCredentialIdentityCollation(ctx context.Context, conn *sql.Conn, name string) error {
	var provider, locale sql.NullString
	// colliculocale 在 PostgreSQL 16 存在，PostgreSQL 18 改名为 colllocale。
	// 用 catalog 行的 JSON 表示兼容两者，避免启动检查绑定到具体大版本。
	err := conn.QueryRowContext(ctx, `SELECT
  collprovider::text,
  COALESCE(to_jsonb(c)->>'colliculocale', to_jsonb(c)->>'colllocale', '')
FROM pg_collation c WHERE c.oid = to_regcollation($1)`, name).Scan(&provider, &locale)
	if errors.Is(err, sql.ErrNoRows) {
		return credentialIdentityCollationError(name, "", "")
	}
	if err != nil {
		return fmt.Errorf("检查 PostgreSQL 排序规则 %q: %w", name, err)
	}
	if provider.String != "i" || locale.String != "und" {
		return credentialIdentityCollationError(name, provider.String, locale.String)
	}
	return nil
}

func requireCredentialIdentityCollation(ctx context.Context, conn *sql.Conn) error {
	var encoding string
	if err := conn.QueryRowContext(ctx, `SELECT current_setting('server_encoding')`).Scan(&encoding); err != nil {
		return fmt.Errorf("读取 PostgreSQL server_encoding: %w", err)
	}
	if err := checkCredentialIdentityServerEncoding(encoding); err != nil {
		return err
	}
	return checkCredentialIdentityCollation(ctx, conn, credentialIdentityCollation)
}
