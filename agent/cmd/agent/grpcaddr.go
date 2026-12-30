package main

import (
	"context"

	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/response"
	"github.com/edr-platform/agent/internal/transport"
)

// isolationServerHosts は隔離中も残す EDR サーバの宛先を返す。
//
// server.url のホストは必ず入れる（REST: ハートビートの HTTP 経路・解除後の
// 取得など）。gRPC の送り先（server.grpc_address）が別のホストなら、それも
// 入れる —— 入れないと、隔離した瞬間にイベントもコマンド（解除の指示を含む）も
// 届かなくなる。同じホストなら 1 つだけ（以前と同じ許可リスト）。
func isolationServerHosts(cfg *config.Config) []string {
	hosts := []string{response.ServerHost(cfg.Server.URL)}
	if g := transport.GRPCHost(cfg); g != "" && g != hosts[0] {
		hosts = append(hosts, g)
	}
	return hosts
}

// startLiveResponse はライブレスポンスを始める。callback_url の照合の相手は
// **server.url だけ**（response.CheckCallbackOrigin）。
//
// ★server.grpc_address を相手にしてはいけない。callback は REST で取りに行く先で、
// gRPC の送り先とは別の問いである。送り先を相手にすると、照合が「設定の 2 か所の
// どちらか」に広がり、片方を書き換えられた者が callback を自分のサーバへ向けられる
// （見直し A1、#2546）。grpcaddr_test.go が、送り先と同じ origin の callback を
// 断ることを測っている。
func startLiveResponse(ctx context.Context, cfg *config.Config, payload response.LiveResponseStartPayload) (*response.LiveResponsePoller, error) {
	return response.StartLiveResponse(ctx, cfg.Server.URL, payload)
}
