package main

import (
	"context"
	"time"

	"github.com/edr-platform/server/internal/casigner"
	"github.com/edr-platform/server/internal/ingestion"
	"github.com/edr-platform/server/internal/store"
)

type agentStoreAdapter struct {
	*store.AgentStore
	signer *casigner.Client
}

// SignCSR shadows store.AgentStore.SignCSR: **ingestion は自分で署名しない。**
// 埋め込んだ store の SignCSR は CA の秘密鍵を読むが、このコンテナには鍵が
// 無い（compose 契約テストが固定している）。署名は api の署名口に依頼する。
func (a *agentStoreAdapter) SignCSR(ctx context.Context, enrollToken, proposedAgentID, csrPEM string, proof store.RenewalProof) (string, string, string, error) {
	return a.signer.SignAgentCSR(ctx, enrollToken, proposedAgentID, csrPEM, proof)
}

func (a *agentStoreAdapter) GetAgentByID(ctx context.Context, id string) (*ingestion.AgentRecord, error) {
	row, err := a.AgentStore.GetAgentByID(ctx, id)
	if err != nil {
		return nil, err
	}
	rec := &ingestion.AgentRecord{
		ID:            row.ID,
		Hostname:      row.Hostname,
		OSType:        row.OSType,
		OSVersion:     row.OSVersion,
		AgentVersion:  row.AgentVersion,
		IPAddresses:   row.IPAddresses,
		Status:        row.Status,
		ConfigVersion: row.ConfigVersion,
	}
	if row.LastSeen != nil {
		rec.LastSeen = *row.LastSeen
	}
	if row.TLSThumbprint != nil {
		rec.TLSThumbprint = *row.TLSThumbprint
	}
	return rec, nil
}

// AgentCertPins converts the store's pin state to the ingestion package's own
// type (this is the only reason the method is here — the values pass through
// unchanged).
func (a *agentStoreAdapter) AgentCertPins(ctx context.Context, agentID string) (ingestion.AgentCertPin, bool, error) {
	pin, found, err := a.AgentStore.AgentCertPins(ctx, agentID)
	if err != nil || !found {
		return ingestion.AgentCertPin{}, found, err
	}
	return ingestion.AgentCertPin{
		Current:  pin.Current,
		Previous: pin.Previous,
		NotAfter: pin.NotAfter,
	}, true, nil
}

func (a *agentStoreAdapter) UpsertAgent(ctx context.Context, agent *ingestion.AgentRecord) error {
	lastSeen := agent.LastSeen
	thumbprint := agent.TLSThumbprint
	row := &store.AgentRow{
		ID:            agent.ID,
		Hostname:      agent.Hostname,
		OSType:        agent.OSType,
		OSVersion:     agent.OSVersion,
		AgentVersion:  agent.AgentVersion,
		IPAddresses:   agent.IPAddresses,
		Status:        agent.Status,
		LastSeen:      &lastSeen,
		TLSThumbprint: &thumbprint,
		ConfigVersion: agent.ConfigVersion,
		EnrolledAt:    time.Now(),
		MachineID:     agent.MachineID,
	}
	return a.AgentStore.UpsertAgent(ctx, row)
}
