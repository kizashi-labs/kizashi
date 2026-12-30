package envcheck

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/edr-platform/server/internal/srcscan"
)

// k8s（`k8s/`）と helm（`deploy/helm/kizashi`）が compose に追随していること
// （2026-12-18 の見直し B15、2026-12-22 に直した）。
//
// compose には次の変更が入っていたが、k8s と helm には 1 つも入っていなかった:
//
//	ingestion        所有者（スーパーユーザ edr）の DSN と PGPASSWORD で繋いでいた
//	                 （compose は最小権限の edr_ingest。migration 560）
//	detection        2 台＋HPA（compose は 1 台。durable を共有して端末のイベントが散る）
//	イメージ名        helm は kizashi/api:1.0.0 —— どこにも push されていない名前
//	migration        当てる段が無い（compose は api の起動時。k8s で api を複数台に
//	                 すると同時に流れる）
//	NATS             無認証（compose は A1 #2546 でサービスごとの資格）
//	非 root          helm は uid 1000 —— どのイメージの利用者とも合わない
//
// **ずれは「片方だけ直した」で起きる**ので、compose を正として、ここで挙げる契約が
// まず compose で成り立つことを確かめ（契約そのものが古くならないように）、
// それから k8s と helm が同じであることを見る。
//
// helm のテンプレートは YAML ではない（描画しないと読めない）ので、環境変数の名前は
// 注記を落とした本文（srcscan）から `- name: X` の形で拾う。描画そのものは
// scripts/helm_charts_render.sh が見る。

// k8sFollowSvc は compose のサービスごとの、k8s と helm での名前。
type k8sFollowSvc struct {
	compose  string // docker-compose.yml のサービス名
	k8s      string // k8s/ の Deployment 名
	helm     string // values.yaml の鍵・templates/<helm>-deployment.yaml
	required []string
	// 持ってはいけない（所有者の資格・管理者を名乗れる秘密）。
	forbidden []string
	// コンテナの uid。Dockerfile の利用者と同じであること。
	uid int
}

var k8sFollowOwnerSecrets = []string{"DATABASE_URL", "PGPASSWORD", "APP_DATABASE_URL", "POSTGRES_PASSWORD", "JWT_SECRET", "ADMIN_PASSWORD"}

var k8sFollowServices = []k8sFollowSvc{
	{
		compose: "api", k8s: "server-api", helm: "api", uid: 10001,
		required: []string{"DATABASE_URL", "PGPASSWORD", "JWT_SECRET", "NATS_USER", "NATS_PASSWORD_FILE",
			"RUN_MIGRATIONS", "INGESTION_TLS_ENABLED", "INGESTION_TLS_HOSTS"},
	},
	{
		compose: "ingestion", k8s: "server-ingest", helm: "ingestion", uid: 65534,
		required: []string{"INGEST_DATABASE_URL", "NATS_USER", "NATS_PASSWORD_FILE", "CA_SIGNER_URL",
			"GRPC_PORT", "TLS_ENABLED", "INGESTION_TLS_HOSTS"},
		forbidden: k8sFollowOwnerSecrets,
	},
	{
		compose: "detection", k8s: "server-detect", helm: "detection", uid: 65534,
		required:  []string{"DETECT_DATABASE_URL", "NATS_USER", "NATS_PASSWORD_FILE"},
		forbidden: k8sFollowOwnerSecrets,
	},
	{
		compose: "frontend", k8s: "frontend", helm: "frontend", uid: 1001,
	},
}

// ── compose ─────────────────────────────────────────────────────────

type k8sFollowCompose struct {
	Services map[string]struct {
		Image       string         `yaml:"image"`
		Environment map[string]any `yaml:"environment"`
		CapDrop     []string       `yaml:"cap_drop"`
		Deploy      map[string]any `yaml:"deploy"`
	} `yaml:"services"`
}

func k8sFollowLoadCompose(t *testing.T, root string) k8sFollowCompose {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "docker-compose.yml")) // #nosec G304 -- repo 内の固定パス
	if err != nil {
		t.Fatal(err)
	}
	var c k8sFollowCompose
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatalf("docker-compose.yml: %v", err)
	}
	return c
}

func k8sFollowComposeEnv(c k8sFollowCompose, svc string) map[string]string {
	out := map[string]string{}
	for k, v := range c.Services[svc].Environment {
		if k == "<<" {
			if m, ok := v.(map[string]any); ok {
				for k2, v2 := range m {
					out[k2] = fmt.Sprint(v2)
				}
			}
			continue
		}
		if v == nil {
			out[k] = ""
			continue
		}
		out[k] = fmt.Sprint(v)
	}
	return out
}

// ── k8s ─────────────────────────────────────────────────────────────

// k8sFollowDoc は k8s/ の 1 文書（必要な形だけ）。
type k8sFollowDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Data map[string]string `yaml:"data"`
	// Secret の stringData（鍵の名前だけを使う）。
	StringData map[string]string `yaml:"stringData"`
	Spec       struct {
		Replicas *int `yaml:"replicas"`
		Strategy struct {
			Type string `yaml:"type"`
		} `yaml:"strategy"`
		ScaleTargetRef struct {
			Name string `yaml:"name"`
		} `yaml:"scaleTargetRef"`
		Template struct {
			Spec k8sFollowPodSpec `yaml:"spec"`
		} `yaml:"template"`
	} `yaml:"spec"`
}

type k8sFollowPodSpec struct {
	SecurityContext struct {
		RunAsUser    *int  `yaml:"runAsUser"`
		RunAsNonRoot *bool `yaml:"runAsNonRoot"`
	} `yaml:"securityContext"`
	InitContainers []k8sFollowContainer `yaml:"initContainers"`
	Containers     []k8sFollowContainer `yaml:"containers"`
}

type k8sFollowContainer struct {
	Name  string   `yaml:"name"`
	Image string   `yaml:"image"`
	Args  []string `yaml:"args"`
	Env   []struct {
		Name      string `yaml:"name"`
		Value     string `yaml:"value"`
		ValueFrom any    `yaml:"valueFrom"`
	} `yaml:"env"`
	EnvFrom []struct {
		ConfigMapRef *struct {
			Name string `yaml:"name"`
		} `yaml:"configMapRef"`
		SecretRef *struct {
			Name string `yaml:"name"`
		} `yaml:"secretRef"`
	} `yaml:"envFrom"`
	SecurityContext struct {
		AllowPrivilegeEscalation *bool `yaml:"allowPrivilegeEscalation"`
		Capabilities             struct {
			Drop []string `yaml:"drop"`
		} `yaml:"capabilities"`
	} `yaml:"securityContext"`
}

// k8sFollowLoadK8s は kustomization.yaml が挙げる文書を全部読む
// （挙げられていないファイルは `kubectl apply -k` で当たらないので見ない）。
func k8sFollowLoadK8s(t *testing.T, root string) []k8sFollowDoc {
	t.Helper()
	dir := filepath.Join(root, "k8s")
	kb, err := os.ReadFile(filepath.Join(dir, "kustomization.yaml")) // #nosec G304 -- repo 内の固定パス
	if err != nil {
		t.Fatal(err)
	}
	var kust struct {
		Resources []string `yaml:"resources"`
	}
	if err := yaml.Unmarshal(kb, &kust); err != nil {
		t.Fatalf("k8s/kustomization.yaml: %v", err)
	}
	if len(kust.Resources) == 0 {
		t.Fatal("k8s/kustomization.yaml の resources が空（走査が壊れている）")
	}
	var docs []k8sFollowDoc
	for _, r := range kust.Resources {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(r))) // #nosec G304 -- repo 内の固定パス
		if err != nil {
			t.Fatalf("k8s/%s: %v", r, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var d k8sFollowDoc
			err := dec.Decode(&d)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("k8s/%s: %v", r, err)
			}
			if d.Kind != "" {
				docs = append(docs, d)
			}
		}
	}
	return docs
}

func k8sFollowFind(docs []k8sFollowDoc, kind, name string) *k8sFollowDoc {
	for i := range docs {
		if docs[i].Kind == kind && docs[i].Metadata.Name == name {
			return &docs[i]
		}
	}
	return nil
}

// k8sFollowContainerEnv は、コンテナに届く環境変数（env と envFrom の中身）。
// envFrom の Secret は鍵を全部数える（丸ごと取り込むと所有者の資格も届く）。
func k8sFollowContainerEnv(docs []k8sFollowDoc, c k8sFollowContainer) map[string]string {
	out := map[string]string{}
	for _, ef := range c.EnvFrom {
		if ef.ConfigMapRef != nil {
			if cm := k8sFollowFind(docs, "ConfigMap", ef.ConfigMapRef.Name); cm != nil {
				for k, v := range cm.Data {
					out[k] = v
				}
			}
		}
		if ef.SecretRef != nil {
			if s := k8sFollowFind(docs, "Secret", ef.SecretRef.Name); s != nil {
				for k := range s.StringData {
					out[k] = "(secret)"
				}
			}
		}
	}
	for _, e := range c.Env {
		v := e.Value
		if e.ValueFrom != nil {
			v = "(ref)"
		}
		out[e.Name] = v
	}
	return out
}

// ── helm ────────────────────────────────────────────────────────────

var k8sFollowHelmComment = regexp.MustCompile(`(?s)\{\{-?\s*/\*.*?\*/\s*-?\}\}`)

// k8sFollowHelmCode は helm のテンプレートから、YAML の注記（# の行）と
// テンプレートの注記（{{/* */}}）を落とした本文を返す。
func k8sFollowHelmCode(t *testing.T, path string) string {
	t.Helper()
	code, err := srcscan.ReadCodeOf(path)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return k8sFollowHelmComment.ReplaceAllString(code, "")
}

var k8sFollowEnvName = regexp.MustCompile(`(?m)^\s*- name: ([A-Z][A-Z0-9_]*)\s*$`)

func k8sFollowHelmEnvNames(code string) map[string]bool {
	out := map[string]bool{}
	for _, m := range k8sFollowEnvName.FindAllStringSubmatch(code, -1) {
		out[m[1]] = true
	}
	return out
}

// k8sFollowHelmEnvValue は `- name: X` の次の行の `value:` を返す（無ければ ""）。
func k8sFollowHelmEnvValue(code, name string) string {
	re := regexp.MustCompile(`(?m)^\s*- name: ` + regexp.QuoteMeta(name) + `\s*\n\s*value:\s*"?([^"\n]*)"?\s*$`)
	if m := re.FindStringSubmatch(code); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func k8sFollowLoadValues(t *testing.T, root string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "deploy", "helm", "kizashi", "values.yaml")) // #nosec G304 -- repo 内の固定パス
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := yaml.Unmarshal(b, &v); err != nil {
		t.Fatalf("values.yaml: %v", err)
	}
	return v
}

func k8sFollowDig(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

// k8sFollowRepo は `repo:tag` の repo。タグは最後の `/` より後の最初の `:` から
// （compose のタグは `${API_IMAGE_TAG:-${IMAGE_TAG:-latest}}` と `:` を含む）。
func k8sFollowRepo(ref string) string {
	slash := strings.LastIndex(ref, "/")
	if i := strings.Index(ref[slash+1:], ":"); i >= 0 {
		return ref[:slash+1+i]
	}
	return ref
}

// ── 試験 ────────────────────────────────────────────────────────────

// TestK8sAndHelmUseThePushedImages: イメージ名は docker.yml が実際に push する名前
// （ghcr.io/<owner>/edr-platform-<service>）であること。compose・k8s・helm のどれも。
//
// 以前の helm は kizashi/api:1.0.0、k8s は ghcr.io/YOUR_ORG/… で、どちらも pull
// できなかった。
func TestK8sAndHelmUseThePushedImages(t *testing.T) {
	t.Skip("公開版は docker.yml を同梱しない")
	root := ingestDBRepoRoot(t)

	b, err := os.ReadFile(filepath.Join(root, ".github", "workflows", "docker.yml")) // #nosec G304 -- repo 内の固定パス
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []struct {
						Service        string `yaml:"service"`
						ComposeService string `yaml:"compose-service"`
					} `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(b, &wf); err != nil {
		t.Fatalf("docker.yml: %v", err)
	}
	pushed := map[string]string{} // compose-service → service
	for _, inc := range wf.Jobs["docker"].Strategy.Matrix.Include {
		pushed[inc.ComposeService] = inc.Service
	}
	if len(pushed) == 0 {
		t.Fatal("docker.yml の jobs.docker.strategy.matrix.include が空（読み方が壊れている）")
	}

	c := k8sFollowLoadCompose(t, root)
	// 持ち主（ghcr.io/<owner>）は docker.yml では ${{ github.repository_owner }} なので、
	// compose の api の名前から取る（その名前自体も下で docker.yml と突き合わせる）。
	apiRepo := k8sFollowRepo(c.Services["api"].Image)
	owner := strings.TrimSuffix(strings.TrimPrefix(apiRepo, "ghcr.io/"), "/edr-platform-server-api")
	if owner == "" || owner == apiRepo || strings.Contains(owner, "/") {
		t.Fatalf("compose の api のイメージ %q から持ち主を読めない（ghcr.io/<owner>/edr-platform-server-api の形のはず）", c.Services["api"].Image)
	}

	docs := k8sFollowLoadK8s(t, root)
	values := k8sFollowLoadValues(t, root)
	registry, _ := k8sFollowDig(values, "global", "imageRegistry").(string)

	for _, s := range k8sFollowServices {
		svc, ok := pushed[s.compose]
		if !ok {
			t.Errorf("docker.yml が %s のイメージを push していない", s.compose)
			continue
		}
		want := "ghcr.io/" + owner + "/edr-platform-" + svc
		if got := k8sFollowRepo(c.Services[s.compose].Image); got != want {
			t.Errorf("docker-compose.yml: %s のイメージが %q（docker.yml が push するのは %q）", s.compose, got, want)
		}

		d := k8sFollowFind(docs, "Deployment", s.k8s)
		if d == nil || len(d.Spec.Template.Spec.Containers) == 0 {
			t.Errorf("k8s/: Deployment %s が無い", s.k8s)
		} else {
			for _, ct := range append(d.Spec.Template.Spec.InitContainers, d.Spec.Template.Spec.Containers...) {
				if got := k8sFollowRepo(ct.Image); got != want {
					t.Errorf("k8s/: %s の %s のイメージが %q（docker.yml が push するのは %q）", s.k8s, ct.Name, got, want)
				}
			}
		}

		repo, _ := k8sFollowDig(values, s.helm, "image", "repository").(string)
		got := repo
		if registry != "" {
			got = registry + "/" + repo
		}
		if got != want {
			t.Errorf("helm values: %s.image が %q（docker.yml が push するのは %q）", s.helm, got, want)
		}
	}
}

// TestK8sAndHelmFollowCompose: サービスごとの環境変数の契約（DB の資格・NATS の資格・
// mTLS・署名口）と非 root が、compose と k8s と helm で同じであること。
func TestK8sAndHelmFollowCompose(t *testing.T) {
	root := ingestDBRepoRoot(t)
	c := k8sFollowLoadCompose(t, root)
	docs := k8sFollowLoadK8s(t, root)
	values := k8sFollowLoadValues(t, root)
	tplDir := filepath.Join(root, "deploy", "helm", "kizashi", "templates")

	for _, s := range k8sFollowServices {
		cenv := k8sFollowComposeEnv(c, s.compose)
		if len(cenv) == 0 {
			t.Errorf("compose の %s に environment が無い（読み方が壊れている）", s.compose)
			continue
		}
		// 契約が compose で成り立つこと（ここが古くなると、下の照合は何も守らない）。
		for _, k := range s.required {
			if _, ok := cenv[k]; !ok {
				t.Errorf("この試験の契約が古い: compose の %s は %s を渡していない", s.compose, k)
			}
		}
		for _, k := range s.forbidden {
			if v := cenv[k]; v != "" {
				t.Errorf("この試験の契約が古い: compose の %s が %s を持っている", s.compose, k)
			}
		}
		if !k8sFollowHas(c.Services[s.compose].CapDrop, "ALL") {
			t.Errorf("この試験の契約が古い: compose の %s に cap_drop: ALL が無い", s.compose)
		}

		// ── k8s ──
		d := k8sFollowFind(docs, "Deployment", s.k8s)
		if d == nil || len(d.Spec.Template.Spec.Containers) == 0 {
			t.Errorf("k8s/: Deployment %s が無い", s.k8s)
		} else {
			ct := d.Spec.Template.Spec.Containers[0]
			kenv := k8sFollowContainerEnv(docs, ct)
			k8sFollowCheckEnv(t, "k8s/ "+s.k8s, s, cenv, kenv)
			if u := d.Spec.Template.Spec.SecurityContext.RunAsUser; u == nil || *u != s.uid {
				t.Errorf("k8s/: %s の runAsUser が %v（イメージの利用者は %d）", s.k8s, k8sFollowDeref(u), s.uid)
			}
			if nr := d.Spec.Template.Spec.SecurityContext.RunAsNonRoot; nr == nil || !*nr {
				t.Errorf("k8s/: %s に runAsNonRoot: true が無い", s.k8s)
			}
			for _, x := range append(d.Spec.Template.Spec.InitContainers, d.Spec.Template.Spec.Containers...) {
				if !k8sFollowHas(x.SecurityContext.Capabilities.Drop, "ALL") {
					t.Errorf("k8s/: %s の %s が能力を落としていない（compose は cap_drop: ALL）", s.k8s, x.Name)
				}
				if p := x.SecurityContext.AllowPrivilegeEscalation; p == nil || *p {
					t.Errorf("k8s/: %s の %s に allowPrivilegeEscalation: false が無い（compose は no-new-privileges）", s.k8s, x.Name)
				}
			}
		}

		// ── helm ──
		code := k8sFollowHelmCode(t, filepath.Join(tplDir, s.helm+"-deployment.yaml"))
		henv := map[string]string{}
		for k := range k8sFollowHelmEnvNames(code) {
			henv[k] = k8sFollowHelmEnvValue(code, k)
		}
		k8sFollowCheckEnv(t, "helm "+s.helm, s, cenv, henv)
		if u, _ := k8sFollowDig(values, s.helm, "podSecurityContext", "runAsUser").(int); u != s.uid {
			t.Errorf("helm values: %s.podSecurityContext.runAsUser が %d（イメージの利用者は %d）", s.helm, u, s.uid)
		}
		drop, _ := k8sFollowDig(values, s.helm, "securityContext", "capabilities", "drop").([]any)
		if !k8sFollowHas(k8sFollowStrings(drop), "ALL") {
			t.Errorf("helm values: %s.securityContext が能力を落としていない", s.helm)
		}
		if ape, ok := k8sFollowDig(values, s.helm, "securityContext", "allowPrivilegeEscalation").(bool); !ok || ape {
			t.Errorf("helm values: %s.securityContext に allowPrivilegeEscalation: false が無い", s.helm)
		}
	}

	// 専用ロールの DSN は helm ではテンプレートの関数で組むので、役名で見る。
	for comp, role := range map[string]string{"ingestion": "edr_ingest", "detection": "edr_detect"} {
		code := k8sFollowHelmCode(t, filepath.Join(tplDir, comp+"-deployment.yaml"))
		if !strings.Contains(code, `"role" "`+role+`"`) {
			t.Errorf("helm %s: DSN を %s で組んでいない（compose と同じ最小権限のロール）", comp, role)
		}
	}
}

// k8sFollowCheckEnv は 1 つのデプロイ形の環境変数を compose の契約と突き合わせる。
func k8sFollowCheckEnv(t *testing.T, where string, s k8sFollowSvc, cenv, env map[string]string) {
	t.Helper()
	for _, k := range s.required {
		if _, ok := env[k]; !ok {
			t.Errorf("%s: %s が無い（compose の %s は渡している）", where, k, s.compose)
		}
	}
	for _, k := range s.forbidden {
		if _, ok := env[k]; ok {
			t.Errorf("%s: %s が渡っている。%s は所有者の資格も管理者の秘密も持たない（compose と同じ）", where, k, s.compose)
		}
	}
	// NATS の利用者名は compose と同じ（deploy/nats/auth.conf の権限がこの名前に付く）。
	if want := cenv["NATS_USER"]; want != "" {
		if got := env["NATS_USER"]; got != want {
			t.Errorf("%s: NATS_USER が %q（compose は %q。権限は名前に付く）", where, got, want)
		}
	}
	// DSN にパスワードを書かない・役は compose と同じ。
	for _, k := range []string{"INGEST_DATABASE_URL", "DETECT_DATABASE_URL"} {
		v, ok := env[k]
		if !ok || !strings.HasPrefix(v, "postgres") {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.User == nil {
			t.Errorf("%s: %s を読めない: %q", where, k, v)
			continue
		}
		cu, _ := url.Parse(cenv[k])
		if cu != nil && cu.User != nil && u.User.Username() != cu.User.Username() {
			t.Errorf("%s: %s が %s で繋ぐ（compose は %s）", where, k, u.User.Username(), cu.User.Username())
		}
		if _, has := u.User.Password(); has {
			t.Errorf("%s: %s にパスワードが入っている（ファイルで受け取る）", where, k)
		}
	}
}

// TestDetectionRunsAsOneReplicaEverywhere: detection は 1 台。compose・k8s・helm の
// どこでも 2 台目を作らない（HPA も、入れ替えの間の 2 台目も）。
//
// 全台が JetStream の durable "detection-engine" を共有して振り分け合うので、同じ端末の
// イベントが別の台に散る（閾値型は見逃し、順序型は成立しない。2026-10-14 実測）。
// 以前の k8s は replicas: 2 ＋ HPA 2〜8、helm は replicaCount: 2 だった。
func TestDetectionRunsAsOneReplicaEverywhere(t *testing.T) {
	root := ingestDBRepoRoot(t)

	c := k8sFollowLoadCompose(t, root)
	var detections []string
	for name := range c.Services {
		if name == "detection" || strings.HasPrefix(name, "detection-") {
			detections = append(detections, name)
		}
	}
	sort.Strings(detections)
	if len(detections) != 1 {
		t.Errorf("この試験の前提が古い: compose の detection が %v（1 台のはず）", detections)
	}
	if r, ok := c.Services["detection"].Deploy["replicas"]; ok {
		t.Errorf("この試験の前提が古い: compose の detection に deploy.replicas: %v がある", r)
	}

	docs := k8sFollowLoadK8s(t, root)
	if d := k8sFollowFind(docs, "Deployment", "server-detect"); d == nil {
		t.Error("k8s/: Deployment server-detect が無い")
	} else {
		if d.Spec.Replicas == nil || *d.Spec.Replicas != 1 {
			t.Errorf("k8s/: server-detect の replicas が %v（1 であること）", k8sFollowDeref(d.Spec.Replicas))
		}
		if d.Spec.Strategy.Type != "Recreate" {
			t.Errorf("k8s/: server-detect の strategy が %q（Recreate でないと入れ替えの間 2 台になる）", d.Spec.Strategy.Type)
		}
	}
	for _, d := range docs {
		if d.Kind == "HorizontalPodAutoscaler" && d.Spec.ScaleTargetRef.Name == "server-detect" {
			t.Errorf("k8s/: HPA %s が server-detect を増やす", d.Metadata.Name)
		}
	}

	values := k8sFollowLoadValues(t, root)
	for _, k := range []string{"replicaCount", "autoscaling"} {
		if v := k8sFollowDig(values, "detection", k); v != nil {
			t.Errorf("helm values: detection.%s がある（台数を値にすると増やせる。1 台固定）", k)
		}
	}
	tplDir := filepath.Join(root, "deploy", "helm", "kizashi", "templates")
	code := k8sFollowHelmCode(t, filepath.Join(tplDir, "detection-deployment.yaml"))
	if !regexp.MustCompile(`(?m)^  replicas: 1\s*$`).MatchString(code) {
		t.Error("helm: detection-deployment.yaml に `replicas: 1` が無い")
	}
	if !regexp.MustCompile(`(?m)^    type: Recreate\s*$`).MatchString(code) {
		t.Error("helm: detection-deployment.yaml の strategy が Recreate でない（入れ替えの間 2 台になる）")
	}
	hpa := k8sFollowHelmCode(t, filepath.Join(tplDir, "hpa.yaml"))
	m := regexp.MustCompile(`\$components := list ([^}]*)`).FindStringSubmatch(hpa)
	if m == nil {
		t.Error("helm: hpa.yaml の対象の一覧を読めない（形が変わった）")
	} else if strings.Contains(m[1], `"detection"`) {
		t.Errorf("helm: hpa.yaml が detection を HPA の対象にしている（%s）", strings.TrimSpace(m[1]))
	}
}

// TestMigrationsRunOnceOutsideTheAPIOnKubernetes: compose は api の起動時に当てる
// （RUN_MIGRATIONS=true。api は 1 台）。k8s / helm では api は複数台なので、起動時には
// 当てず（false）、Job が `api-server migrate` で 1 回だけ当て、api の Pod は
// initContainer の `await-migrations` で待つ。
//
// store.RunMigrations には排他が無い。以前の k8s / helm は RUN_MIGRATIONS を渡さず
// （既定 false）、**migration を当てる段がどこにも無かった。**
func TestMigrationsRunOnceOutsideTheAPIOnKubernetes(t *testing.T) {
	root := ingestDBRepoRoot(t)

	c := k8sFollowLoadCompose(t, root)
	if v := k8sFollowComposeEnv(c, "api")["RUN_MIGRATIONS"]; v != "true" {
		t.Errorf("この試験の前提が古い: compose の api の RUN_MIGRATIONS が %q", v)
	}
	// サブコマンドが実在すること（名前を変えたら Job と initContainer も変える）。
	main, err := srcscan.ReadCode(filepath.Join(root, "server", "cmd", "api", "migrate_cmd.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(main, `case "migrate", "await-migrations":`) {
		t.Fatal("cmd/api が migrate / await-migrations を受け付けていない（migrate_cmd.go の subcommand）")
	}

	// ── k8s ──
	docs := k8sFollowLoadK8s(t, root)
	api := k8sFollowFind(docs, "Deployment", "server-api")
	if api == nil {
		t.Fatal("k8s/: Deployment server-api が無い")
	}
	apiImage := api.Spec.Template.Spec.Containers[0].Image
	if v := k8sFollowContainerEnv(docs, api.Spec.Template.Spec.Containers[0])["RUN_MIGRATIONS"]; v != "false" {
		t.Errorf("k8s/: server-api の RUN_MIGRATIONS が %q（false であること。当てるのは Job）", v)
	}
	if !k8sFollowRuns(api.Spec.Template.Spec.InitContainers, "await-migrations", apiImage) {
		t.Error("k8s/: server-api に `await-migrations` の initContainer が無い（Job より先に古いスキーマで動き出す）")
	}
	var jobs int
	for _, d := range docs {
		if d.Kind == "Job" && k8sFollowRuns(d.Spec.Template.Spec.Containers, "migrate", apiImage) {
			jobs++
		}
	}
	if jobs != 1 {
		t.Errorf("k8s/: api のイメージで `migrate` を流す Job が %d 個（kustomization.yaml に 1 個）", jobs)
	}

	// ── helm ──
	tplDir := filepath.Join(root, "deploy", "helm", "kizashi", "templates")
	apiCode := k8sFollowHelmCode(t, filepath.Join(tplDir, "api-deployment.yaml"))
	if v := k8sFollowHelmEnvValue(apiCode, "RUN_MIGRATIONS"); v != "false" {
		t.Errorf("helm: api の RUN_MIGRATIONS が %q（false であること。当てるのは migrate の Job）", v)
	}
	if !strings.Contains(apiCode, `args: ["await-migrations"]`) {
		t.Error("helm: api に `await-migrations` の initContainer が無い")
	}
	job := k8sFollowHelmCode(t, filepath.Join(tplDir, "migrate-job.yaml"))
	for _, want := range []string{
		"kind: Job",
		`args: ["migrate"]`,
		"helm.sh/hook: pre-install,pre-upgrade",
		`image: {{ include "kizashi.image" (dict "root" . "image" .Values.api.image) }}`,
	} {
		if !strings.Contains(job, want) {
			t.Errorf("helm: migrate-job.yaml に %q が無い", want)
		}
	}
	// Job が載せる Secret は Job より先に作られていること（hook の weight）。
	sec := k8sFollowHelmCode(t, filepath.Join(tplDir, "secrets.yaml"))
	if !strings.Contains(sec, "helm.sh/hook: pre-install,pre-upgrade") || !strings.Contains(sec, `helm.sh/hook-weight: "-10"`) {
		t.Error("helm: secrets.yaml が migrate の Job より先に作られない（hook と weight -10）")
	}
}

func k8sFollowRuns(cs []k8sFollowContainer, arg, image string) bool {
	for _, c := range cs {
		if len(c.Args) == 1 && c.Args[0] == arg && k8sFollowRepo(c.Image) == k8sFollowRepo(image) {
			return true
		}
	}
	return false
}

// TestK8sNatsAuthIsComposesAuth: k8s の NATS は compose と同じ auth.conf で動く
// （kustomize は根の外のファイルを読めないので写している）。資格はサービスごとで、
// commands.> に publish できるのは api だけ（nats_auth_test.go が auth.conf 側を見る）。
func TestK8sNatsAuthIsComposesAuth(t *testing.T) {
	root := ingestDBRepoRoot(t)
	want, err := srcscan.ReadCodeOf(filepath.Join(root, "deploy", "nats", "auth.conf"))
	if err != nil {
		t.Fatal(err)
	}
	docs := k8sFollowLoadK8s(t, root)
	cm := k8sFollowFind(docs, "ConfigMap", "nats-config")
	if cm == nil {
		t.Fatal("k8s/: ConfigMap nats-config が無い")
	}
	got := srcscan.CodeOf("auth.conf", []byte(cm.Data["auth.conf"]))
	if k8sFollowNorm(got) != k8sFollowNorm(want) {
		t.Errorf("k8s/nats.yaml の auth.conf が deploy/nats/auth.conf と違う（向こうを直したら写し直すこと）")
	}
	if !strings.Contains(cm.Data["nats.conf"], "include ./auth.conf") {
		t.Error("k8s/nats.yaml の nats.conf が auth.conf を読み込んでいない（無認証で上がる）")
	}
	ss := k8sFollowFind(docs, "StatefulSet", "nats")
	if ss == nil || len(ss.Spec.Template.Spec.Containers) == 0 {
		t.Fatal("k8s/: StatefulSet nats が無い")
	}
	env := k8sFollowContainerEnv(docs, ss.Spec.Template.Spec.Containers[0])
	for _, k := range []string{"NATS_API_PASSWORD", "NATS_INGESTION_PASSWORD", "NATS_DETECTION_PASSWORD", "NATS_CLUSTER_PASSWORD"} {
		if v := env[k]; v != "(ref)" {
			t.Errorf("k8s/nats.yaml: %s を Secret から渡していない（%q）", k, v)
		}
	}
}

func k8sFollowNorm(s string) string {
	var out []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func k8sFollowHas(xs []string, want string) bool {
	for _, x := range xs {
		if strings.EqualFold(strings.TrimSpace(x), want) {
			return true
		}
	}
	return false
}

func k8sFollowStrings(xs []any) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, fmt.Sprint(x))
	}
	return out
}

func k8sFollowDeref(p *int) any {
	if p == nil {
		return "（無し）"
	}
	return *p
}

// TestIngestionTLSHasHostsWhenEnabled: mTLS（TLS_ENABLED=true）で証明書のファイルを
// 渡さないなら、INGESTION_TLS_HOSTS が空だと ingestion は起動時に断る
// （server/cmd/ingestion/tls.go の ingestionTLSConfig）。k8s は値が入っていること、
// helm は空のまま描画させない fail があることを見る（#2583 の Codex の指摘、P5-54）。
func TestIngestionTLSHasHostsWhenEnabled(t *testing.T) {
	root := ingestDBRepoRoot(t)

	docs := k8sFollowLoadK8s(t, root)
	for _, name := range []string{"server-ingest", "server-api"} {
		d := k8sFollowFind(docs, "Deployment", name)
		if d == nil {
			t.Errorf("k8s/: Deployment %s が無い", name)
			continue
		}
		for _, c := range d.Spec.Template.Spec.Containers {
			env := k8sFollowContainerEnv(docs, c)
			if name == "server-ingest" && env["TLS_ENABLED"] != "true" {
				continue
			}
			if env["TLS_CERT_FILE"] == "" && strings.TrimSpace(env["INGESTION_TLS_HOSTS"]) == "" {
				t.Errorf("k8s/: %s/%s の INGESTION_TLS_HOSTS が空（mTLS では ingestion が起動時に断る）", name, c.Name)
			}
		}
	}

	code := k8sFollowHelmCode(t, filepath.Join(root, "deploy", "helm", "kizashi", "templates", "ingestion-deployment.yaml"))
	if !regexp.MustCompile(`if and \.Values\.ingestion\.tls\.enabled \(not \.Values\.ingestion\.tls\.hosts\)\s*\}\}\s*\{\{-?\s*fail `).MatchString(code) {
		t.Error("helm: ingestion-deployment.yaml に「tls.enabled で hosts が空なら fail」が無い（空のまま入ると ingestion が起動時に断る）")
	}
}
