package db

import (
	"testing"
)

func TestTaskAuthorizedCIDRsSetListAndValidate(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTask("authorized cidrs", "scope", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	if err := d.SetTaskAuthorizedCIDRs(task.ID, []string{
		"10.0.0.0/8", "10.0.0.0/8", " 172.16.0.0/12 ",
	}); err != nil {
		t.Fatal(err)
	}
	cidrs, err := d.ListTaskAuthorizedCIDRs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrs) != 2 || cidrs[0].String() != "10.0.0.0/8" || cidrs[1].String() != "172.16.0.0/12" {
		t.Fatalf("cidrs = %v", cidrs)
	}

	if err := d.SetTaskAuthorizedCIDRs(task.ID, []string{"not-a-cidr"}); err == nil {
		t.Fatal("invalid CIDR was accepted")
	}
	cidrs, err = d.ListTaskAuthorizedCIDRs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrs) != 2 {
		t.Fatalf("invalid update changed stored rows: %v", cidrs)
	}

	if err := d.SetTaskAuthorizedCIDRs(task.ID, nil); err != nil {
		t.Fatal(err)
	}
	cidrs, err = d.ListTaskAuthorizedCIDRs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrs) != 0 {
		t.Fatalf("clear left rows: %v", cidrs)
	}
}

func TestCreateTaskWithAuthorizedCIDRs(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	task, err := d.CreateTaskWithOptions("envelope task", "scope", TaskCreateOptions{
		AuthorizedCIDRs: []string{"10.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	cidrs, err := d.ListTaskAuthorizedCIDRs(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cidrs) != 2 || cidrs[0].String() != "10.0.0.0/8" || cidrs[1].String() != "172.16.0.0/12" {
		t.Fatalf("cidrs = %v", cidrs)
	}
	if _, err := d.CreateTaskWithOptions("bad envelope", "scope", TaskCreateOptions{
		AuthorizedCIDRs: []string{"not-a-cidr"},
	}); err == nil {
		t.Fatal("invalid CIDR at creation was accepted")
	}
}
