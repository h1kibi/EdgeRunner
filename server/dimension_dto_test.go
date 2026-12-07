package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingDTORetainsDimension(t *testing.T) {
	withDimension := &db.Node{Kind: db.KindFinding, Payload: []byte(`{"summary":"idor","dimension":"authz"}`)}
	if got := findingDTO(withDimension).Dimension; got != "authz" {
		t.Fatalf("dimension=%q want authz", got)
	}
	legacy := &db.Node{Kind: db.KindFinding, Payload: []byte(`{"summary":"legacy"}`)}
	if got := findingDTO(legacy).Dimension; got != "other" {
		t.Fatalf("legacy dimension=%q want other", got)
	}
	fromDB := findingFromDB(&db.DBFinding{ID: 1, Dimension: "injection"}, nil)
	if got := fromDB.Dimension; got != "injection" {
		t.Fatalf("db finding dimension=%q want injection", got)
	}
	legacyDB := findingFromDB(&db.DBFinding{ID: 2}, nil)
	if got := legacyDB.Dimension; got != "other" {
		t.Fatalf("legacy db finding dimension=%q want other", got)
	}
}
