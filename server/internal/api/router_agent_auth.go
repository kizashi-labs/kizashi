package api

import (
	"github.com/gin-gonic/gin"

	mw "github.com/edr-platform/server/internal/api/middleware"
)

// agentRESTAuth は agent 向け REST（URL の :id で端末を名乗る経路）に張る認証。
//
// **sysAccess の後ろに張ります。** 秘密値の照合は agents を読むので、
// テナントが決まる前の名乗り（system）が先に要ります。
//
// 張った経路は agent_rest_auth_routes_test.go が名前で留めます。agent が
// :id を名乗って書き込む経路を足すときは、ここを通してください。
func (s *Server) agentRESTAuth() gin.HandlerFunc {
	return s.agentRESTAuthParam("id")
}

// agentRESTAuthParam は端末を :id 以外の名前で名乗る経路用（例:
// /api/v1/process-rules/agent/:agent_id）。param は経路の名前と一致させること。
func (s *Server) agentRESTAuthParam(param string) gin.HandlerFunc {
	var lookup mw.AgentTokenLookup
	if s.handlers != nil && s.handlers.agents != nil && s.handlers.agents.Store != nil {
		lookup = s.handlers.agents.Store
	}
	return mw.AgentRESTAuthParam(lookup, s.agentAuthMode, param)
}
