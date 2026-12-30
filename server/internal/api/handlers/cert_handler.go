package handlers

import (
	"net/http"

	"github.com/edr-platform/server/internal/cert"
	"github.com/gin-gonic/gin"
)

// CertHandler serves the agent CA certificate.
//
// 端末証明書の署名はここでは行わない（以前の POST /agents/:id/cert/enroll は
// 任意の ID で署名できたため削除した）。署名は ingestion の Enroll から
// api の内部署名口（internal/casigner）に依頼される。
type CertHandler struct {
	ca *cert.CAManager
}

// NewCertHandler creates a new CertHandler.
func NewCertHandler(ca *cert.CAManager) *CertHandler {
	return &CertHandler{ca: ca}
}

// GetCA handles GET /api/v1/agents/:id/cert/ca
// Returns the CA certificate PEM. Public — no auth required for agent bootstrap.
func (h *CertHandler) GetCA(c *gin.Context) {
	if h.ca == nil {
		c.JSON(http.StatusServiceUnavailable, gin.H{"error": "CA証明書マネージャが初期化されていません"})
		return
	}
	c.Data(http.StatusOK, "application/x-pem-file", h.ca.CAPem())
}
