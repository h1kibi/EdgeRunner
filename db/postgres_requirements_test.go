package db

import (
	"strings"
	"testing"
)

func TestCredentialIdentityCollationDiagnostic(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	conn, err := d.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	err = checkCredentialIdentityCollation(t.Context(), conn, "artex_test_missing_icu_collation")
	if err == nil {
		t.Fatal("missing ICU collation was accepted")
	}
	for _, want := range []string{"不存在", "--with-icu", "postgres:16-alpine", "server_encoding"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("diagnostic %q does not mention %q", err, want)
		}
	}
}

func TestCredentialIdentityCollationErrorExplainsProviderAndLocale(t *testing.T) {
	providerErr := credentialIdentityCollationError("und-x-icu", "c", "")
	if !strings.Contains(providerErr.Error(), "不是 ICU 排序规则") {
		t.Fatalf("provider diagnostic = %v", providerErr)
	}
	localeErr := credentialIdentityCollationError("und-x-icu", "i", "en-US")
	if !strings.Contains(localeErr.Error(), "不是 root Unicode 排序规则") {
		t.Fatalf("locale diagnostic = %v", localeErr)
	}
}

func TestCredentialIdentityServerEncodingDiagnostic(t *testing.T) {
	if err := checkCredentialIdentityServerEncoding("UTF8"); err != nil {
		t.Fatalf("UTF8 rejected: %v", err)
	}
	err := checkCredentialIdentityServerEncoding("LATIN1")
	if err == nil {
		t.Fatal("non-UTF8 database encoding was accepted")
	}
	for _, want := range []string{"LATIN1", "ENCODING 'UTF8'", "Unicode"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("diagnostic %q does not mention %q", err, want)
		}
	}
}
