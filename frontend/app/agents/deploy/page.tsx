'use client'

import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'
import { buildInstallCommand, buildReviewedInstallSteps, installerArch, type InstallerArch, type InstallerOS } from '@/lib/installerCommands'
import {
  Download, RefreshCw, Copy, Check, Eye, EyeOff,
  Terminal, Monitor, Server, AlertTriangle, ChevronRight,
  Cpu, Package
} from 'lucide-react'

import { PageDataUnavailable } from '@/components/PageDataUnavailable'
import { PageSaveFailed } from '@/components/PageSaveFailed'

export default function AgentDeployPage() {
  const qc = useQueryClient()
  const [tab, setTab] = useState<InstallerOS>('linux')
  const [arch, setArch] = useState<InstallerArch>('amd64')
  const [showToken, setShowToken] = useState(false)
  const [copied, setCopied] = useState<string | null>(null)

  // 宛先は、このコンソールを開いている URL。以前は設定の server_grpc_url を使い、
  // そこから `:9090` を取った先の /install.sh を案内していたが、その経路は無い
  // （2026-12-26 に検証 EC2 で 404）。インストーラ画面・展開ウィザードと同じ経路に揃える。
  const [serverURL, setServerURL] = useState('')
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setServerURL(window.location.origin)
  }, [])

  // 登録トークンはこの画面で発行する（期限 24 時間・1 台、migration 521）。平文は
  // 発行の応答にしか無いので state にだけ持つ。以前は settings.enrollment_token
  // （期限も回数も無い全テナント共通の 1 本）を「ワンタイム」と表示して埋めていた。
  const [token, setToken] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const regenMutation = useMutation<{ token: string; enrollment_token: { expires_at: string } }, Error, void>({
    mutationFn: () =>
      apiFetch('/api/v1/settings/enrollment-tokens', {
        method: 'POST',
        body: JSON.stringify({ label: 'エージェントデプロイ画面', ttl_hours: 24, max_uses: 1 }),
      }),
    onSuccess: (res) => {
      setToken(res.token)
      setExpiresAt(res.enrollment_token.expires_at)
      qc.invalidateQueries({ queryKey: ['enrollment-tokens'] })
    },
  })

  const maskedToken = token ? token.slice(0, 8) + '••••••••••••••••••••••••••••' : '(トークン未生成)'

  const copyText = (text: string, key: string) => {
    navigator.clipboard.writeText(text).then(() => {
      setCopied(key)
      setTimeout(() => setCopied(null), 2000)
    })
  }

  const oneliner = buildInstallCommand(tab, arch, serverURL, token, true)
  const reviewedSteps = tab === 'windows' ? '' : buildReviewedInstallSteps(tab, arch, serverURL, token)

  return (
    <div className="p-6 space-y-6 max-w-4xl">
      <PageDataUnavailable />
      <PageSaveFailed className="mb-4" />
      <div>
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <Download className="w-6 h-6 text-blue-400" />
          エージェントデプロイ
        </h1>
        <p className="text-[#8899aa] mt-1">エンドポイントにEDRエージェントをインストールします</p>
      </div>

      {/* Enrollment Token */}
      <div className="bg-[#111827] border border-[#1e2d42] rounded-xl p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h2 className="text-white font-semibold flex items-center gap-2">
              <Server className="w-4 h-4 text-blue-400" />
              エンロールメントトークン
            </h2>
            <p className="text-[#8899aa] text-sm mt-0.5">新しいエージェント 1 台の登録に使えるトークン（24 時間）。複数台なら「エージェントインストーラー」で回数を指定して発行します</p>
          </div>
          <button
            onClick={() => regenMutation.mutate()}
            disabled={regenMutation.isPending}
            className="flex items-center gap-2 px-3 py-1.5 bg-[#161f33] hover:bg-[#1d2f4a] text-[#8899aa] hover:text-white rounded-lg text-sm transition-colors"
          >
            <RefreshCw className={`w-4 h-4 ${regenMutation.isPending ? 'animate-spin' : ''}`} />
            {token ? '発行し直す' : '発行'}
          </button>
        </div>

        <div className="flex items-center gap-2">
          <code className="flex-1 bg-[#080c14] border border-[#1e2d42] rounded-lg px-4 py-3 text-sm font-mono text-green-400 break-all">
            {showToken ? (token || '(未生成)') : maskedToken}
          </code>
          <button
            onClick={() => setShowToken(!showToken)}
            className="p-2.5 bg-[#161f33] hover:bg-[#1d2f4a] rounded-lg text-[#8899aa] hover:text-white transition-colors"
          >
            {showToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
          </button>
          <button
            onClick={() => copyText(token, 'token')}
            disabled={!token}
            className="p-2.5 bg-[#161f33] hover:bg-[#1d2f4a] rounded-lg text-[#8899aa] hover:text-white transition-colors disabled:opacity-50"
          >
            {copied === 'token' ? <Check className="w-4 h-4 text-green-400" /> : <Copy className="w-4 h-4" />}
          </button>
        </div>

        {regenMutation.isError && (
          <p className="mt-3 text-sm text-red-400">発行できませんでした（{regenMutation.error.message}）。</p>
        )}
        {!token && (
          <div className="mt-3 flex items-center gap-2 text-yellow-400 text-sm">
            <AlertTriangle className="w-4 h-4" />
            トークンがありません。「発行」で発行してください（値はこの画面にだけ表示され、保存されません）。
          </div>
        )}

        <div className="mt-4 grid grid-cols-2 gap-3">
          <div className="bg-[#080c14] rounded-lg p-3">
            <p className="text-[#5a6a7a] text-xs mb-1">サーバーURL</p>
            <p className="text-white text-sm font-mono">{serverURL}</p>
          </div>
          <div className="bg-[#080c14] rounded-lg p-3">
            <p className="text-[#5a6a7a] text-xs mb-1">トークン有効期限</p>
            <p className="text-white text-sm">{expiresAt ? `${new Date(expiresAt).toLocaleString('ja-JP')} まで・1 台` : '—'}</p>
          </div>
        </div>
      </div>

      {/* Architecture overview */}
      <div className="bg-[#111827] border border-[#1e2d42] rounded-xl p-5">
        <h2 className="text-white font-semibold mb-4 flex items-center gap-2">
          <Cpu className="w-4 h-4 text-purple-400" />
          エージェントアーキテクチャ
        </h2>
        <div className="grid grid-cols-4 gap-3">
          {[
            { label: 'プロセス監視', desc: 'ETW / /proc', color: 'blue' },
            { label: 'ファイル監視', desc: 'FSEvents / inotify', color: 'green' },
            { label: 'ネットワーク監視', desc: 'WFP / netlink', color: 'purple' },
            { label: 'DNS監視', desc: 'ETW / /proc/net', color: 'yellow' },
          ].map(({ label, desc, color }) => (
            <div key={label} className="bg-[#080c14] rounded-lg p-3 text-center">
              <div className={`text-${color}-400 font-medium text-sm`}>{label}</div>
              <div className="text-[#5a6a7a] text-xs mt-1">{desc}</div>
            </div>
          ))}
        </div>
        <div className="mt-3 flex items-center justify-center gap-2 text-[#5a6a7a] text-sm">
          <div className="flex-1 border-t border-[#1e2d42]" />
          <ChevronRight className="w-4 h-4" />
          <span>mTLS gRPC</span>
          <ChevronRight className="w-4 h-4" />
          <span>インジェスションサーバー (:9091)</span>
          <ChevronRight className="w-4 h-4" />
          <span>検知エンジン (NATS)</span>
          <div className="flex-1 border-t border-[#1e2d42]" />
        </div>
      </div>

      {/* Installation Instructions */}
      <div className="bg-[#111827] border border-[#1e2d42] rounded-xl">
        <div className="flex border-b border-[#1e2d42]">
          {[
            { key: 'linux',   label: 'Linux',   icon: Terminal },
            { key: 'windows', label: 'Windows', icon: Monitor  },
            { key: 'macos',   label: 'macOS',   icon: Cpu      },
          ].map(({ key, label, icon: Icon }) => (
            <button
              key={key}
              onClick={() => { setTab(key as InstallerOS); setArch(installerArch(key)) }}
              className={`flex items-center gap-2 px-5 py-3 text-sm font-medium transition-colors border-b-2 ${
                tab === key
                  ? 'text-blue-400 border-blue-400'
                  : 'text-[#8899aa] border-transparent hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4" />
              {label}
            </button>
          ))}
        </div>

        <div className="p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm">
            <span className="text-[#8899aa]">CPU:</span>
            {([['amd64', tab === 'macos' ? 'Intel' : 'x86_64'], ['arm64', tab === 'macos' ? 'Apple Silicon' : 'ARM64']] as [InstallerArch, string][]).map(([a, label]) => (
              <button
                key={a}
                onClick={() => setArch(a)}
                aria-pressed={arch === a}
                className={`px-3 py-1 rounded-lg border transition-colors ${
                  arch === a ? 'border-blue-400 text-blue-400' : 'border-[#1e2d42] text-[#8899aa] hover:text-white'
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          <div>
            <div className="flex items-center justify-between mb-2">
              <p className="text-[#8899aa] text-sm font-medium">{tab === 'windows' ? 'PowerShell（管理者として実行）' : 'ワンライナーインストール (推奨)'}</p>
              <button
                onClick={() => copyText(oneliner, 'oneliner')}
                className="flex items-center gap-1.5 text-xs text-[#8899aa] hover:text-white transition-colors"
              >
                {copied === 'oneliner' ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
                コピー
              </button>
            </div>
            <pre className="bg-[#080c14] rounded-lg p-4 text-sm font-mono text-green-300 overflow-x-auto whitespace-pre-wrap break-all">
              {oneliner}
            </pre>
          </div>

          {tab !== 'windows' && (
            <div>
              <div className="flex items-center justify-between mb-2">
                <p className="text-[#8899aa] text-sm font-medium">中身を確認してから実行する手順</p>
                <button
                  onClick={() => copyText(reviewedSteps, 'reviewed')}
                  className="flex items-center gap-1.5 text-xs text-[#8899aa] hover:text-white transition-colors"
                >
                  {copied === 'reviewed' ? <Check className="w-3.5 h-3.5 text-green-400" /> : <Copy className="w-3.5 h-3.5" />}
                  コピー
                </button>
              </div>
              <pre className="bg-[#080c14] rounded-lg p-4 text-sm font-mono text-green-300 overflow-x-auto whitespace-pre-wrap break-all">
                {reviewedSteps}
              </pre>
            </div>
          )}

          {tab === 'linux' && (
            <>
              <div className="bg-blue-900/20 border border-blue-700/40 rounded-lg p-4">
                <p className="text-blue-300 text-sm font-medium mb-2">必要な権限</p>
                <ul className="text-blue-200/70 text-sm space-y-1 list-disc list-inside">
                  <li>インストール: root または sudo</li>
                  <li>eBPFプロセス監視: <code className="text-blue-300">CAP_SYS_ADMIN</code></li>
                  <li>ネットワーク隔離: <code className="text-blue-300">CAP_NET_ADMIN</code></li>
                  <li>ファイル監視: <code className="text-blue-300">CAP_DAC_READ_SEARCH</code></li>
                </ul>
              </div>
            </>
          )}

          {tab === 'windows' && (
            <>
              <div className="bg-blue-900/20 border border-blue-700/40 rounded-lg p-4">
                <p className="text-blue-300 text-sm font-medium mb-2">インストール先</p>
                <div className="text-blue-200/70 text-sm space-y-1 font-mono">
                  <p>バイナリ: <span className="text-white">C:\Program Files\EDR Agent\</span></p>
                  <p>設定:     <span className="text-white">C:\Program Files\EDR Agent\config.toml</span></p>
                  <p>ログ:     <span className="text-white">C:\Program Files\EDR Agent\logs\</span></p>
                  <p>隔離:     <span className="text-white">C:\ProgramData\EDRAgent\quarantine\</span></p>
                  <p>サービス: <span className="text-white">EDRWatchdog (自動起動)</span></p>
                </div>
              </div>

              <div className="bg-yellow-900/20 border border-yellow-700/40 rounded-lg p-4">
                <p className="text-yellow-300 text-sm font-medium mb-1 flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4" />
                  注意事項
                </p>
                <p className="text-yellow-200/70 text-sm">
                  Windows Defenderや他のAVソフトウェアがエージェントをブロックする可能性があります。
                  インストール前にC:\Program Files\EDR Agentを除外リストに追加してください。
                </p>
              </div>
            </>
          )}

          {tab === 'macos' && (
            <>
              <div className="bg-blue-900/20 border border-blue-700/40 rounded-lg p-4">
                <p className="text-blue-300 text-sm font-medium mb-2">インストール先</p>
                <div className="text-blue-200/70 text-sm space-y-1 font-mono">
                  <p>バイナリ: <span className="text-white">/opt/edr-agent/</span></p>
                  <p>設定:     <span className="text-white">/etc/edr-agent/config.toml</span></p>
                  <p>ログ:     <span className="text-white">/var/log/edr-agent/</span></p>
                  <p>隔離:     <span className="text-white">/var/lib/edr-agent/quarantine/</span></p>
                  <p>サービス: <span className="text-white">com.edrplatform.agent (launchd)</span></p>
                </div>
              </div>

              <div className="bg-blue-900/20 border border-blue-700/40 rounded-lg p-4">
                <p className="text-blue-300 text-sm font-medium mb-2">必要な権限</p>
                <ul className="text-blue-200/70 text-sm space-y-1 list-disc list-inside">
                  <li>インストール: sudo / 管理者アカウント</li>
                  <li>ファイル監視: Full Disk Access (システム環境設定 → セキュリティ → プライバシー)</li>
                  <li>ネットワーク隔離: pfctl (管理者権限で自動付与)</li>
                  <li>プロセス監視: <code className="text-blue-300">com.apple.security.endpoint-security.client</code> entitlement</li>
                </ul>
              </div>

              <div className="bg-yellow-900/20 border border-yellow-700/40 rounded-lg p-4">
                <p className="text-yellow-300 text-sm font-medium mb-1 flex items-center gap-1.5">
                  <AlertTriangle className="w-4 h-4" />
                  macOS Gatekeeperについて
                </p>
                <p className="text-yellow-200/70 text-sm">
                  初回実行時に Gatekeeper によってブロックされる場合があります。
                  システム設定 → セキュリティとプライバシー で「このまま開く」を選択するか、
                  <code className="text-yellow-300 mx-1">sudo spctl --add /opt/edr-agent/edr-agent</code>
                  を実行してください。
                </p>
              </div>
            </>
          )}

          <p className="text-xs text-[#8899aa]">
            Docker と Kubernetes への配備は未提供です。公開しているコンテナイメージはありません。
          </p>
        </div>
      </div>

      {/* Build from source */}
      <div className="bg-[#111827] border border-[#1e2d42] rounded-xl p-5">
        <h2 className="text-white font-semibold mb-4 flex items-center gap-2">
          <Package className="w-4 h-4 text-green-400" />
          ソースからビルド
        </h2>
        <div className="grid grid-cols-3 gap-4">
          {[
            { os: 'Linux (amd64)', cmd: 'make build-linux', color: 'green', output: 'agent, watchdog' },
            { os: 'Windows (amd64)', cmd: 'make build-windows', color: 'blue', output: 'agent.exe, watchdog.exe' },
            { os: 'macOS (amd64)', cmd: 'make build-darwin', color: 'purple', output: 'agent-darwin, watchdog-darwin' },
          ].map(({ os, cmd, color, output }) => (
            <div key={os} className="bg-[#080c14] rounded-lg p-4">
              <p className={`text-${color}-400 font-medium text-sm mb-2`}>{os}</p>
              <code className="text-[#8899aa] text-xs font-mono block mb-2">{cmd}</code>
              <p className="text-[#5a6a7a] text-xs">出力: {output}</p>
            </div>
          ))}
        </div>
        <div className="mt-3">
          <pre className="bg-[#080c14] rounded-lg p-4 text-sm font-mono text-[#8899aa] overflow-x-auto">
{`# 全プラットフォーム向けビルド
cd agent
make all

# テスト実行
make test`}
          </pre>
        </div>
      </div>
    </div>
  )
}
