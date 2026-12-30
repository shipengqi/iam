package service

import (
	"errors"
	"testing"

	"github.com/iam-platform/iam/packages/go/platform/auditchain"
)

// R20：链头与检查点响应语义必须分开；检查点序号不能覆盖已核对的链头。
func TestAuditVerifyResultSeparatesHeadAndCheckpoint(t *testing.T) {
	cp := &auditchain.Checkpoint{Sequence: 7, HeadHash: "cp_hash"}
	verification := auditchain.Verification{
		Head:       auditchain.Head{Sequence: 10, HeadHash: "head_hash"},
		Checkpoint: cp,
	}
	ok := auditVerifyResultFrom(verification, nil)
	if !ok.Valid || !ok.CheckpointVerified || ok.Sequence != 10 || ok.HeadHash != "head_hash" ||
		ok.CheckpointSequence != 7 || ok.CheckpointHash != "cp_hash" {
		t.Fatalf("valid result = %+v", ok)
	}

	mismatch := auditVerifyResultFrom(verification, errors.New("checkpoint head does not match verified chain"))
	if mismatch.Valid || mismatch.CheckpointVerified || mismatch.Sequence != 10 || mismatch.HeadHash != "head_hash" ||
		mismatch.CheckpointSequence != 7 || mismatch.CheckpointHash != "cp_hash" ||
		mismatch.Reason != "checkpoint head does not match verified chain" {
		t.Fatalf("invalid result = %+v", mismatch)
	}

	noCP := auditVerifyResultFrom(auditchain.Verification{Head: auditchain.Head{Sequence: 3, HeadHash: "h3"}}, nil)
	if !noCP.Valid || noCP.CheckpointVerified || noCP.Sequence != 3 || noCP.HeadHash != "h3" ||
		noCP.CheckpointSequence != 0 || noCP.CheckpointHash != "" {
		t.Fatalf("no checkpoint result = %+v", noCP)
	}

	tampered := auditVerifyResultFrom(auditchain.Verification{}, errors.New("audit hash mismatch"))
	if tampered.Valid || tampered.Sequence != 0 || tampered.HeadHash != "" || tampered.Reason != "audit hash mismatch" {
		t.Fatalf("tampered result = %+v", tampered)
	}
}
