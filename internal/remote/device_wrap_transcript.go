package remote

import (
	"encoding/binary"
	"time"
)

func deviceApprovalTranscript(organizationID, vaultID, approverID, targetID string, ephemeral, nonce, wrapped, approvalNonce []byte, issuedAt, expiresAt time.Time) []byte {
	value := []byte("c6s.device.approval.v1\x00")
	for _, part := range [][]byte{[]byte(organizationID), []byte(vaultID), []byte(approverID), []byte(targetID), ephemeral, nonce, wrapped, approvalNonce} {
		value = binary.BigEndian.AppendUint32(value, uint32(len(part)))
		value = append(value, part...)
	}
	value = binary.BigEndian.AppendUint64(value, uint64(issuedAt.Unix()))
	return binary.BigEndian.AppendUint64(value, uint64(expiresAt.Unix()))
}
