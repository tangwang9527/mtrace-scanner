// mtrace: lightweight metadata-source -> security-sink candidate extractor for Go K8s controllers.
// Stage 0: whole-repo pass: string constants (to resolve metadata keys) and one-level helper
//
//	summaries (functions whose return value is derived from a metadata field of a parameter).
//
// Stage 1: metadata source anchors (Labels/Annotations/OwnerReferences/Name + Get* getters + helper calls)
// Stage 2: intra-function def-use propagation to sinks:
//
//	resource lookup (Get/List), mutation (Create/Update/Patch/Delete/...),
//	privileged decision (metadata written into a privileged field, e.g. device-plugin
//	Envs/Mounts/Devices, NodeName, SecurityContext), admission decision (M2).
//
// M2 rule: admission-handler decisions where the metadata-ABSENT branch allows without an identity check.
//
// Form of an M1 candidate is decided by the CARRIER: the object whose metadata is read.
//
//	M1-A  carrier is a Namespace
//	M1-B  carrier is another namespaced object a tenant can write (workload, Secret, ConfigMap, custom resource)
//	M1-?  carrier kind not resolved statically (generic interface or unknown); Stage 2 resolves it
//
// Carriers that are cluster-scoped (Node, ClusterRole, ...) get m_type "out-of-scope": an ordinary tenant
// cannot write them, so C1 fails. They stay in the output (score lowered by 1) so the exclusion can be counted.
// Set MTRACE_FORM=legacy to get the old rule (only Namespace -> M1-A, workload kinds -> M1-B).
// Stdlib only (go/ast). Usage: mtrace <repo-dir> > candidates.json
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

var metaFields = map[string]string{"Labels": "Label", "Annotations": "Annotation", "OwnerReferences": "OwnerReference"}
var metaGetters = map[string]string{"GetLabels": "Label", "GetAnnotations": "Annotation", "GetOwnerReferences": "OwnerReference", "GetName": "Name"}
var workloadKinds = map[string]bool{"Pod": true, "Deployment": true, "StatefulSet": true, "DaemonSet": true, "Job": true, "CronJob": true, "ReplicaSet": true, "PodTemplateSpec": true}

// client-go accessor -> kind, used to type `x, err := c.CoreV1().Pods(ns).Get(...)`
var accessorKinds = map[string]string{"Namespaces": "Namespace", "Pods": "Pod", "Deployments": "Deployment", "StatefulSets": "StatefulSet",
	"DaemonSets": "DaemonSet", "Jobs": "Job", "CronJobs": "CronJob", "ReplicaSets": "ReplicaSet",
	"Secrets": "Secret", "ConfigMaps": "ConfigMap", "Services": "Service", "ServiceAccounts": "ServiceAccount",
	"Endpoints": "Endpoints", "EndpointSlices": "EndpointSlice", "Ingresses": "Ingress", "PersistentVolumeClaims": "PersistentVolumeClaim",
	"Roles": "Role", "RoleBindings": "RoleBinding", "NetworkPolicies": "NetworkPolicy", "Events": "Event", "Leases": "Lease",
	"ResourceQuotas": "ResourceQuota", "LimitRanges": "LimitRange", "ResourceClaims": "ResourceClaim",
	"Nodes": "Node", "ClusterRoles": "ClusterRole", "ClusterRoleBindings": "ClusterRoleBinding", "PersistentVolumes": "PersistentVolume",
	"StorageClasses": "StorageClass", "CertificateSigningRequests": "CertificateSigningRequest", "PriorityClasses": "PriorityClass"}

// built-in namespaced kinds a tenant can normally create/patch in its own namespace
var namespacedBuiltins = map[string]bool{"Secret": true, "ConfigMap": true, "Service": true, "ServiceAccount": true, "Endpoints": true,
	"EndpointSlice": true, "Ingress": true, "PersistentVolumeClaim": true, "Role": true, "RoleBinding": true, "NetworkPolicy": true,
	"Event": true, "Lease": true, "ResourceQuota": true, "LimitRange": true, "PodDisruptionBudget": true, "HorizontalPodAutoscaler": true,
	"ResourceClaim": true, "ResourceClaimTemplate": true}

// built-in cluster-scoped kinds: an ordinary tenant cannot write their metadata
var clusterBuiltins = map[string]bool{"Node": true, "ClusterRole": true, "ClusterRoleBinding": true, "PersistentVolume": true,
	"StorageClass": true, "CertificateSigningRequest": true, "PriorityClass": true, "CustomResourceDefinition": true,
	"ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true, "APIService": true, "DeviceClass": true,
	"ResourceSlice": true, "RuntimeClass": true, "IngressClass": true}

// types that only say "some object": the carrier kind is decided at the call site, not here
var genericKinds = map[string]bool{"Object": true, "Unstructured": true, "PartialObjectMetadata": true, "ObjectMeta": true,
	"ObjectMetaAccessor": true, "Interface": true, "any": true, "RuntimeObject": true, "Accessor": true, "MetaObject": true,
	"ObjectReference": true, "ListInterface": true}

// suffixes of cache/lister/client types: SecretCache -> Secret, NamespaceLister -> Namespace, PodList -> Pod
var kindSuffixes = []string{"Lister", "Cache", "Client", "Controller", "Informer", "Interface", "List"}

var selectSinks = map[string]bool{"Get": true, "List": true}
var mutateSinks = map[string]bool{"Create": true, "Update": true, "UpdateStatus": true, "Patch": true, "Apply": true, "Delete": true,
	"DeleteCollection": true, "DeleteAllOf": true, "Bind": true, "Evict": true, "EvictV1": true, "Allocate": true}

// fields whose value is a privileged decision when written from metadata (M1-B "privileged decision")
var privFields = map[string]bool{"Envs": true, "Mounts": true, "Devices": true, "DeviceSpecs": true, "CDIDevices": true,
	"NodeName": true, "Privileged": true, "HostPath": true, "HostNetwork": true, "HostPID": true, "HostIPC": true,
	"ServiceAccountName": true, "SecurityContext": true, "Capabilities": true, "RunAsUser": true, "AllowPrivilegeEscalation": true}

// receivers that are never Kubernetes clients
var nonClientPkgs = map[string]bool{"http": true, "os": true, "viper": true, "sync": true, "url": true, "json": true, "strings": true, "resty": true}

type Candidate struct {
	Score        int    `json:"score"`
	MType        string `json:"m_type"`
	Pattern      string `json:"pattern"`
	MetadataType string `json:"metadata_type"`
	MetadataKey  string `json:"metadata_key"`
	ResourceType string `json:"resource_type"`
	CarrierClass string `json:"carrier_class"` // namespace | workload | namespaced | custom | cluster | generic | unknown
	CarrierScope string `json:"carrier_scope"` // namespaced | cluster | unknown
	SourceLoc    string `json:"source_location"`
	SourceExpr   string `json:"source_expr"`
	Function     string `json:"function"`
	SinkLoc      string `json:"sink_location"`
	SinkExpr     string `json:"sink_expr"`
	InHandler    bool   `json:"in_admission_handler"`
	IdentityRef  bool   `json:"function_references_userinfo"`
	FromRequest  bool   `json:"source_from_admission_request"`
}

var fset = token.NewFileSet()
var root string
var consts = map[string]string{}     // const name -> string value (package-agnostic, best effort)
var summaries = map[string]summary{} // helper func name -> what metadata its result carries
var retKinds = map[string]string{}   // func name -> kind of its first result, e.g. getPendingPod -> Pod ("!" = ambiguous)
var fieldTypes = map[string]string{} // "dir|Struct.field" and "|Struct.field" -> kind of the field ("!" = ambiguous)
var crdScopes = map[string]string{}  // CRD kind -> "Namespaced" | "Cluster", read from CRD manifests in the repo
var legacyForm = os.Getenv("MTRACE_FORM") == "legacy"

type summary struct {
	mtype, kind, key string
	arg              int // index of the parameter whose metadata the helper returns (-1: unknown)
}

func src(n ast.Node) string {
	var b bytes.Buffer
	printer.Fprint(&b, fset, n)
	s := strings.Join(strings.Fields(b.String()), " ")
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}
func loc(n ast.Node) string {
	p := fset.Position(n.Pos())
	r, _ := filepath.Rel(root, p.Filename)
	return fmt.Sprintf("%s:%d", r, p.Line)
}

// ---- per-function analysis ----
type fn struct {
	name    string
	dir     string // package directory, used to resolve struct field types
	body    *ast.BlockStmt
	params  map[string]bool
	handler bool
	types   map[string]string // var -> kind (best effort)
	decoded map[string]bool   // vars decoded from the admission request (requester-controlled)
}

type source struct {
	node       ast.Expr
	mtype, key string
	kind       string
	fromReq    bool
	root       string // root identifier of the object the metadata was read from
}

func kindOf(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return kindOf(t.X)
	case *ast.UnaryExpr:
		return kindOf(t.X)
	case *ast.CompositeLit:
		return kindOf(t.Type)
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.Ident:
		return t.Name
	case *ast.TypeAssertExpr:
		if t.Type != nil {
			return kindOf(t.Type)
		}
	case *ast.ArrayType: // []*v1.Pod -> Pod
		return kindOf(t.Elt)
	case *ast.MapType: // map[string]*v1.Secret -> Secret
		return kindOf(t.Value)
	case *ast.ParenExpr:
		return kindOf(t.X)
	}
	return ""
}

// normKind strips cache/lister/client suffixes: SecretCache -> Secret, PodList -> Pod.
func normKind(k string) string {
	if k == "!" {
		return ""
	}
	for _, suf := range kindSuffixes {
		if b := strings.TrimSuffix(k, suf); b != k && b != "" && b[0] >= 'A' && b[0] <= 'Z' {
			return b
		}
	}
	return k
}

func setAmbiguous(m map[string]string, key, kind string) {
	if old, ok := m[key]; ok && old != kind {
		m[key] = "!"
		return
	}
	m[key] = kind
}

func fieldKind(dir, structKind, field string) string {
	if k, ok := fieldTypes[dir+"|"+structKind+"."+field]; ok && k != "!" {
		return k
	}
	if k := fieldTypes["|"+structKind+"."+field]; k != "!" {
		return k
	}
	return ""
}

// exprKind: best-effort kind of the object an expression evaluates to.
//
//	pod                 -> type of pod
//	h.secrets           -> declared type of field secrets in h's struct
//	h.secrets.Get(...)  -> Secret (SecretCache.Get returns a Secret)
//	getPod(...)         -> declared result type of getPod
func exprKind(f *fn, e ast.Expr) string {
	switch t := e.(type) {
	case *ast.Ident:
		return f.types[t.Name]
	case *ast.ParenExpr:
		return exprKind(f, t.X)
	case *ast.StarExpr:
		return exprKind(f, t.X)
	case *ast.UnaryExpr:
		return exprKind(f, t.X)
	case *ast.CompositeLit, *ast.TypeAssertExpr:
		return kindOf(t)
	case *ast.IndexExpr: // pods[i], secrets[name]
		return normKind(exprKind(f, t.X))
	case *ast.SelectorExpr:
		if base := exprKind(f, t.X); base != "" {
			if k := fieldKind(f.dir, base, t.Sel.Name); !basicTypes[k] {
				return k
			}
		}
	case *ast.CallExpr:
		if k := kindOfCall(t); k != "" {
			return k
		}
		if sel, ok := t.Fun.(*ast.SelectorExpr); ok && strings.HasPrefix(sel.Sel.Name, "DeepCopy") {
			return exprKind(f, sel.X) // x.DeepCopy() has the kind of x
		}
		if sel, ok := t.Fun.(*ast.SelectorExpr); ok && (selectSinks[sel.Sel.Name] || sel.Sel.Name == "Lister" || sel.Sel.Name == "Cache") {
			if k := normKind(exprKind(f, sel.X)); k != "" {
				return k
			}
		}
		if k := retKinds[calleeName(t)]; k != "!" {
			return k
		}
	}
	return ""
}

// helper objects that are passed around next to Kubernetes objects but never carry their metadata
var nonObjectKinds = map[string]bool{"Logger": true, "Entry": true, "Recorder": true, "EventRecorder": true, "Scheme": true,
	"RESTMapper": true, "Manager": true, "Request": true, "Response": true, "Duration": true, "Time": true}

var basicTypes = map[string]bool{"string": true, "bool": true, "int": true, "int32": true, "int64": true, "uint": true,
	"uint32": true, "uint64": true, "float64": true, "byte": true, "rune": true, "error": true}

// objectKind: the kind names a concrete object type (not empty, generic, basic, a context, or a cache/client type).
func objectKind(k string) bool {
	if k == "" || k == "!" || basicTypes[k] || genericKinds[k] || nonObjectKinds[k] || k == "T" || k == "Context" {
		return false
	}
	return normKind(k) == k
}

// carrier classifies the kind of the object whose metadata is read.
func carrier(kind string) (class, scope string) {
	switch {
	case kind == "":
		return "unknown", "unknown"
	case genericKinds[kind] || kind == "T":
		return "generic", "unknown"
	case kind == "Namespace":
		return "namespace", "cluster" // tenants usually may patch their own Namespace's metadata (attack model)
	case workloadKinds[kind]:
		return "workload", "namespaced"
	case namespacedBuiltins[kind]:
		return "namespaced", "namespaced"
	case clusterBuiltins[kind]:
		return "cluster", "cluster"
	case kind[0] < 'A' || kind[0] > 'Z' || kind == "Context" || nonObjectKinds[kind]:
		return "unknown", "unknown" // basic or local helper type, not a Kubernetes object
	}
	switch crdScopes[kind] {
	case "Cluster":
		return "cluster", "cluster"
	case "Namespaced":
		return "custom", "namespaced"
	}
	return "custom", "unknown" // custom resource or project type; scope not found in the repo's CRD manifests
}

// kindOfCall: `c.CoreV1().Pods(ns).Get(...)` -> Pod
func kindOfCall(e ast.Expr) string {
	k := ""
	ast.Inspect(e, func(n ast.Node) bool {
		if s, ok := n.(*ast.SelectorExpr); ok {
			if v, ok := accessorKinds[s.Sel.Name]; ok && k == "" {
				k = v
			}
		}
		return k == ""
	})
	return k
}

func rootIdent(e ast.Expr) *ast.Ident {
	for {
		switch t := e.(type) {
		case *ast.Ident:
			return t
		case *ast.SelectorExpr:
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.CallExpr:
			e = t.Fun
		case *ast.StarExpr:
			e = t.X
		case *ast.ParenExpr:
			e = t.X
		case *ast.TypeAssertExpr:
			e = t.X
		case *ast.UnaryExpr:
			e = t.X
		default:
			return nil
		}
	}
}

func isAdmissionObjParam(name, typ string) bool {
	// controller-runtime CustomValidator/Defaulter: obj / newObj are requester-controlled, oldObj is stored state
	return strings.Contains(typ, "runtime.Object") && !strings.HasPrefix(strings.ToLower(name), "old")
}

func newFn(name, dir string, ft *ast.FuncType, body *ast.BlockStmt) *fn {
	f := &fn{name: name, dir: dir, body: body, handler: isHandler(name, ft), types: map[string]string{}, decoded: map[string]bool{}, params: map[string]bool{}}
	if ft.Params != nil {
		for _, p := range ft.Params.List {
			for _, n := range p.Names {
				f.types[n.Name] = kindOf(p.Type)
				f.params[n.Name] = true
				if f.handler && isAdmissionObjParam(n.Name, src(p.Type)) {
					f.decoded[n.Name] = true
				}
			}
		}
	}
	collectTypes(f)
	return f
}

func collectTypes(f *fn) {
	ast.Inspect(f.body, func(n ast.Node) bool {
		switch s := n.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) == len(s.Rhs) {
				for i, l := range s.Lhs {
					id, ok := l.(*ast.Ident)
					if !ok {
						continue
					}
					switch r := s.Rhs[i].(type) {
					case *ast.CompositeLit:
						f.types[id.Name] = kindOf(r)
					case *ast.UnaryExpr:
						if r.Op == token.AND {
							f.types[id.Name] = kindOf(r)
						}
					case *ast.CallExpr: // pod := getPendingPod(...), s := h.secrets.Get(...)
						if _, known := f.types[id.Name]; !known || f.types[id.Name] == "" {
							if k := exprKind(f, r); k != "" {
								f.types[id.Name] = k
							}
						}
					case *ast.Ident, *ast.SelectorExpr, *ast.IndexExpr: // x := y, x := h.obj, x := pods[0]
						if _, known := f.types[id.Name]; !known {
							if k := exprKind(f, r); k != "" {
								f.types[id.Name] = k
							}
						}
					case *ast.TypeAssertExpr: // pod := obj.(*corev1.Pod)
						f.types[id.Name] = kindOf(r)
						if x := rootIdent(r.X); x != nil && f.decoded[x.Name] {
							f.decoded[id.Name] = true
						}
					}
				}
			} else if len(s.Rhs) == 1 { // pod, err := c.CoreV1().Pods(ns).Get(...)
				if id, ok := s.Lhs[0].(*ast.Ident); ok {
					if c, ok := s.Rhs[0].(*ast.CallExpr); ok && f.types[id.Name] == "" {
						if k := exprKind(f, c); k != "" {
							f.types[id.Name] = k
						}
					}
					if ta, ok := s.Rhs[0].(*ast.TypeAssertExpr); ok { // pod, ok := obj.(*corev1.Pod)
						f.types[id.Name] = kindOf(ta)
						if x := rootIdent(ta.X); x != nil && f.decoded[x.Name] {
							f.decoded[id.Name] = true
						}
					}
				}
			}
		case *ast.CallExpr:
			if sel, ok := s.Fun.(*ast.SelectorExpr); ok && len(s.Args) == 2 {
				name := sel.Sel.Name
				if name == "Decode" || name == "DecodeRaw" || (name == "Unmarshal" && strings.Contains(src(s.Args[0]), "Raw")) {
					if r := rootIdent(s.Args[1]); r != nil {
						f.decoded[r.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			if s.Type != nil {
				for _, n := range s.Names {
					f.types[n.Name] = kindOf(s.Type)
				}
			}
		case *ast.RangeStmt:
			// for _, ns := range nsList.Items  -> approximate List->Kind
			if v, ok := s.Value.(*ast.Ident); ok {
				if k := normKind(exprKind(f, s.X)); k != "" {
					f.types[v.Name] = k
				} else if r := rootIdent(s.X); r != nil {
					if k := normKind(f.types[r.Name]); k != "" {
						f.types[v.Name] = k
					}
				}
			}
		}
		return true
	})
}

// isWriteTarget: the selector is on the left of `=` (a metadata write, not a read)
func writeTargets(body ast.Node) map[ast.Node]bool {
	w := map[ast.Node]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && a.Tok == token.ASSIGN {
			for _, l := range a.Lhs {
				if ix, ok := l.(*ast.IndexExpr); ok {
					l = ix.X
				}
				w[l] = true
			}
		}
		return true
	})
	return w
}

func calleeName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func findSources(f *fn) []source {
	var out []source
	writes := writeTargets(f.body)
	mk := func(node, obj ast.Expr, mt string) source {
		s := source{node: node, mtype: mt}
		if r := rootIdent(obj); r != nil {
			s.kind, s.fromReq, s.root = f.types[r.Name], f.decoded[r.Name], r.Name
		}
		if k := exprKind(f, obj); k != "" && !genericKinds[k] { // h.infra.meta -> declared field type
			s.kind = k
		}
		return s
	}
	ast.Inspect(f.body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false // analysed separately
		}
		switch e := n.(type) {
		case *ast.SelectorExpr:
			if mt, ok := metaFields[e.Sel.Name]; ok && !writes[e] {
				out = append(out, mk(e, e.X, mt))
			}
		case *ast.CallExpr:
			if s, ok := e.Fun.(*ast.SelectorExpr); ok {
				if mt, ok := metaGetters[s.Sel.Name]; ok && len(e.Args) == 0 {
					out = append(out, mk(e, s.X, mt))
					return true
				}
			}
			// helper that returns metadata of its argument, e.g. decodePodSingleDevice(t, pod)
			if sm, ok := summaries[calleeName(e)]; ok {
				if len(e.Args) > 0 {
					arg := e.Args[len(e.Args)-1] // default: last argument; prefer one whose kind is known
					for _, a := range e.Args {
						if r := rootIdent(a); r != nil && f.types[r.Name] != "" {
							arg = a
							break
						}
					}
					s := mk(e, arg, sm.mtype) // root/fromReq as before (keeps helper-of-helper chains)
					if sm.arg >= 0 && sm.arg < len(e.Args) && !objectKind(s.kind) {
						// fill the gap from the argument the helper actually reads metadata from;
						// an object kind already resolved is kept
						k := exprKind(f, e.Args[sm.arg])
						if r := rootIdent(e.Args[sm.arg]); !objectKind(k) && r != nil {
							k = f.types[r.Name]
						}
						if k != "" && k != "!" && !basicTypes[k] && !nonObjectKinds[k] && k != "Context" {
							s.kind = k // object kind, or at least the generic interface it is passed as
						}
					}
					if s.kind == "" {
						s.kind = sm.kind
					}
					s.key = sm.key
					out = append(out, s)
				}
			}
		}
		return true
	})
	return out
}

// touches reports whether n contains srcNode or any tainted ident.
func touches(n ast.Node, srcNode ast.Node, tainted map[string]bool) bool {
	hit := false
	ast.Inspect(n, func(x ast.Node) bool {
		if hit {
			return false
		}
		if x == srcNode {
			hit = true
			return false
		}
		if id, ok := x.(*ast.Ident); ok && tainted[id.Name] {
			hit = true
		}
		return true
	})
	return hit
}

// propagate taint through assignments, var decls and range loops (flow-insensitive fixpoint)
func propagate(f *fn, srcNode ast.Node) map[string]bool {
	tainted := map[string]bool{}
	mark := func(e ast.Expr) bool {
		id := rootIdent(e) // x = ..., x.f = ..., x[k] = ... all taint x
		if id == nil || id.Name == "_" || tainted[id.Name] || id.Name == "ctx" || f.types[id.Name] == "Context" {
			return false
		}
		tainted[id.Name] = true
		return true
	}
	for changed := true; changed; {
		changed = false
		ast.Inspect(f.body, func(n ast.Node) bool {
			switch a := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.AssignStmt:
				for _, r := range a.Rhs {
					if touches(r, srcNode, tainted) {
						for _, l := range a.Lhs {
							changed = mark(l) || changed
						}
						break
					}
				}
			case *ast.ValueSpec:
				for _, v := range a.Values {
					if touches(v, srcNode, tainted) {
						for _, nm := range a.Names {
							changed = mark(nm) || changed
						}
						break
					}
				}
			case *ast.RangeStmt:
				if touches(a.X, srcNode, tainted) {
					if a.Key != nil {
						changed = mark(a.Key) || changed
					}
					if a.Value != nil {
						changed = mark(a.Value) || changed
					}
				}
			}
			return true
		})
	}
	return tainted
}

func mtypeOf(kind string) string {
	if legacyForm {
		switch {
		case kind == "Namespace":
			return "M1-A"
		case workloadKinds[kind]:
			return "M1-B"
		}
		return "M1-?"
	}
	switch class, _ := carrier(kind); class {
	case "namespace":
		return "M1-A"
	case "workload", "namespaced", "custom":
		return "M1-B"
	case "cluster":
		return "out-of-scope" // cluster-scoped carrier: an ordinary tenant cannot write it, so C1 fails
	}
	return "M1-?"
}

func refsUserInfo(n ast.Node) bool {
	hit := false
	ast.Inspect(n, func(x ast.Node) bool {
		if s, ok := x.(*ast.SelectorExpr); ok && s.Sel.Name == "UserInfo" {
			hit = true
		}
		return !hit
	})
	return hit
}

// isAllowReturn: `return nil` (capsule convention) or a return containing admission.Allowed
func isAllowReturn(s ast.Stmt) bool {
	r, ok := s.(*ast.ReturnStmt)
	if !ok {
		return false
	}
	if len(r.Results) == 1 {
		if id, ok := r.Results[0].(*ast.Ident); ok && id.Name == "nil" {
			return true
		}
	}
	if len(r.Results) == 2 { // CustomValidator: return nil, nil
		a, _ := r.Results[0].(*ast.Ident)
		b, _ := r.Results[1].(*ast.Ident)
		if a != nil && b != nil && a.Name == "nil" && b.Name == "nil" {
			return true
		}
	}
	return strings.Contains(src(r), "Allowed(")
}

func isDenyBody(b *ast.BlockStmt) bool {
	t := src(b)
	return strings.Contains(t, "Denied(") || strings.Contains(t, "Errored(") || strings.Contains(t, "Forbidden") || strings.Contains(t, "NewInvalid")
}

// presence test: `_, ok := m[k]; ok`, `len(x) > 0`, `len(x) != 0`, `x != nil`
// absence test:  `!ok`, `len(x) == 0`, `x == nil`
func condPolarity(ifs *ast.IfStmt) string {
	c := src(ifs.Cond)
	switch {
	case strings.Contains(c, "== 0") || strings.HasPrefix(c, "!") || strings.Contains(c, "== nil") || strings.Contains(c, `== ""`):
		return "absence"
	case strings.Contains(c, "> 0") || strings.Contains(c, "!= 0") || strings.Contains(c, "!= nil") || strings.Contains(c, `!= ""`) || c == "ok" || strings.HasSuffix(c, "; ok"):
		return "presence"
	}
	if ifs.Init != nil && strings.Contains(src(ifs.Init), ", ok :=") && strings.TrimSpace(c) == "ok" {
		return "presence"
	}
	return ""
}

// stmtLists maps every if-statement to the statement list that directly contains it
// (blocks, switch cases and select cases), so "the rest of the block" is computed correctly.
type slot struct {
	list []ast.Stmt
	i    int
}

func stmtLists(body ast.Node) map[*ast.IfStmt]slot {
	m := map[*ast.IfStmt]slot{}
	add := func(list []ast.Stmt) {
		for i, s := range list {
			if ifs, ok := s.(*ast.IfStmt); ok {
				m[ifs] = slot{list, i}
			}
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch b := n.(type) {
		case *ast.BlockStmt:
			add(b.List)
		case *ast.CaseClause:
			add(b.Body)
		case *ast.CommClause:
			add(b.Body)
		}
		return true
	})
	return m
}

// chainArgsTouch: taint in the receiver chain, e.g. c.CoreV1().Secrets(tainted).Get(ctx, name)
func chainArgsTouch(e ast.Expr, srcNode ast.Node, tainted map[string]bool) bool {
	for {
		switch t := e.(type) {
		case *ast.CallExpr:
			for _, a := range t.Args {
				if touches(a, srcNode, tainted) {
					return true
				}
			}
			e = t.Fun
		case *ast.SelectorExpr:
			e = t.X
		default:
			return false
		}
	}
}

func privFieldIn(e ast.Expr) string {
	for {
		switch t := e.(type) {
		case *ast.SelectorExpr:
			if privFields[t.Sel.Name] {
				return t.Sel.Name
			}
			e = t.X
		case *ast.IndexExpr:
			e = t.X
		case *ast.StarExpr:
			e = t.X
		default:
			return ""
		}
	}
}

func analyse(f *fn, cands *[]Candidate) {
	srcs := findSources(f)
	if len(srcs) == 0 {
		return
	}
	userRef := refsUserInfo(f.body)
	lists := stmtLists(f.body)
	for _, s := range srcs {
		if s.key == "" {
			if ix, ok := parentIndex(f.body, s.node); ok {
				s.key = keyString(ix.Index)
			}
		}
		tainted := propagate(f, s.node)
		class, scope := carrier(s.kind)
		base := Candidate{MType: mtypeOf(s.kind), MetadataType: s.mtype, MetadataKey: s.key, ResourceType: s.kind,
			CarrierClass: class, CarrierScope: scope,
			SourceLoc: loc(s.node), SourceExpr: src(s.node), Function: f.name, FromRequest: s.fromReq, InHandler: f.handler, IdentityRef: userRef}
		m1score := 3
		if s.mtype == "Name" {
			m1score = 2 // selecting by an object's own name is usually by design
		}
		if class == "cluster" {
			m1score-- // cluster-scoped carrier: an ordinary tenant cannot write it (C1 normally fails)
		}
		emit := func(n ast.Node, expr, pattern string, score int) {
			c := base
			c.SinkLoc, c.SinkExpr, c.Pattern, c.Score = loc(n), expr, pattern, score
			*cands = append(*cands, c)
		}

		ast.Inspect(f.body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.FuncLit:
				return false
			case *ast.IfStmt:
				if !f.handler || x.End() < s.node.Pos() || isErrCheck(x.Cond) {
					return true
				}
				if !(touches(x.Cond, s.node, tainted) || (x.Init != nil && touches(x.Init, s.node, tainted))) {
					return true
				}
				direct := s.fromReq && (within(x.Cond, s.node) || (x.Init != nil && within(x.Init, s.node)) || tainted[condIdent(x)])
				c := base
				c.MType, c.SinkLoc, c.SinkExpr = "M2", loc(x), "if "+src(x.Cond)
				pol := condPolarity(x)
				var rest, all []ast.Stmt
				if sl, ok := lists[x]; ok {
					rest, all = sl.list[sl.i+1:], sl.list
				}
				restAllows := len(rest) > 0 && isAllowReturn(rest[len(rest)-1])
				restIdentity := false
				for _, r := range rest {
					restIdentity = restIdentity || refsUserInfo(r)
				}
				switch {
				case direct && pol == "presence" && x.Else == nil && isDenyBody(x.Body) && restAllows && !restIdentity:
					c.Pattern, c.Score = "presence-gated guard: metadata absent -> falls through to allow, no identity check", 6
				case direct && pol == "absence" && len(x.Body.List) == 1 && isAllowReturn(x.Body.List[0]):
					c.Pattern, c.Score = "absence early-allow: metadata absent -> return allow before any identity check", 6
					for _, r := range all {
						if refsUserInfo(r) {
							c.Score = 4 // identity checked elsewhere in the same block
						}
					}
				default:
					c.Pattern, c.Score = "metadata-dependent admission decision", 2
				}
				*cands = append(*cands, c)
			case *ast.AssignStmt: // privileged decision: metadata written into a privileged field
				if x.End() < s.node.Pos() {
					return true
				}
				for _, r := range x.Rhs {
					if touches(r, s.node, tainted) {
						for _, l := range x.Lhs {
							if fld := privFieldIn(l); fld != "" {
								emit(x, src(x), "metadata reaches privileged field ("+fld+")", m1score)
							}
						}
						break
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && privFields[k.Name] && x.End() >= s.node.Pos() && touches(x.Value, s.node, tainted) {
					emit(x, src(x), "metadata reaches privileged field ("+k.Name+")", m1score)
				}
			case *ast.CallExpr:
				sel, ok := x.Fun.(*ast.SelectorExpr)
				if !ok || x.End() < s.node.Pos() {
					return true
				}
				name := sel.Sel.Name
				if !selectSinks[name] && !mutateSinks[name] {
					return true
				}
				if r := rootIdent(sel.X); r != nil && nonClientPkgs[r.Name] {
					return true
				}
				hit := chainArgsTouch(sel.X, s.node, tainted)
				for _, a := range x.Args {
					hit = hit || touches(a, s.node, tainted)
				}
				if !hit {
					return true
				}
				if selectSinks[name] {
					emit(x, src(x), "metadata selects resource (lookup key/selector)", m1score)
				} else {
					emit(x, src(x), "metadata reaches mutation", m1score)
				}
			}
			return true
		})
	}
}

func condIdent(x *ast.IfStmt) string {
	if id, ok := x.Cond.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func keyString(e ast.Expr) string {
	k := src(e)
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		if v, err := strconv.Unquote(lit.Value); err == nil {
			return v
		}
	}
	name := k
	if sel, ok := e.(*ast.SelectorExpr); ok {
		name = sel.Sel.Name
	}
	if v, ok := consts[name]; ok {
		return k + "=" + v
	}
	return k
}

func parentIndex(body ast.Node, target ast.Node) (*ast.IndexExpr, bool) {
	var res *ast.IndexExpr
	ast.Inspect(body, func(n ast.Node) bool {
		if ix, ok := n.(*ast.IndexExpr); ok && ix.X == target {
			res = ix
			return false
		}
		return res == nil
	})
	return res, res != nil
}

func within(n ast.Node, t ast.Node) bool { return t.Pos() >= n.Pos() && t.End() <= n.End() }

func isErrCheck(c ast.Expr) bool {
	t := src(c)
	return t == "err != nil" || t == "err == nil"
}

func isHandler(name string, ft *ast.FuncType) bool {
	if ft == nil {
		return false
	}
	if ft.Results != nil {
		for _, r := range ft.Results.List {
			t := src(r.Type)
			if strings.Contains(t, "admission.Response") || strings.Contains(t, "admission.Warnings") || strings.Contains(t, "AdmissionResponse") {
				return true
			}
		}
	}
	if ft.Params != nil {
		for _, p := range ft.Params.List {
			t := src(p.Type)
			if strings.Contains(t, "admission.Request") || strings.Contains(t, "AdmissionReview") || strings.Contains(t, "admission.Attributes") {
				return true
			}
		}
	}
	short := name[strings.LastIndex(name, ".")+1:]
	return short == "ValidateCreate" || short == "ValidateUpdate" || short == "ValidateDelete"
}

// ---- whole-repo passes ----
type funcUnit struct {
	name string
	dir  string
	ft   *ast.FuncType
	body *ast.BlockStmt
	decl bool
}

// summarize marks helpers whose return value is derived from metadata of one of their parameters.
func summarize(units []funcUnit) {
	for round := 0; round < 2; round++ { // two rounds cover helper-of-helper
		for _, u := range units {
			if !u.decl {
				continue
			}
			short := u.name[strings.LastIndex(u.name, ".")+1:]
			if _, done := summaries[short]; done || selectSinks[short] || mutateSinks[short] || metaGetters[short] != "" {
				continue
			}
			if u.ft.Results == nil || len(u.ft.Results.List) == 0 {
				continue
			}
			if rt := src(u.ft.Results.List[0].Type); strings.Contains(rt, "Context") || strings.Contains(rt, "Response") || rt == "error" {
				continue // tracing contexts, admission responses and errors are not metadata values
			}
			f := newFn(u.name, u.dir, u.ft, u.body)
			for _, s := range findSources(f) {
				if !f.params[s.root] || s.mtype == "Name" {
					continue
				}
				tainted := propagate(f, s.node)
				found := false
				ast.Inspect(f.body, func(n ast.Node) bool {
					if _, ok := n.(*ast.FuncLit); ok {
						return false
					}
					if r, ok := n.(*ast.ReturnStmt); ok {
						for _, e := range r.Results {
							if touches(e, s.node, tainted) {
								found = true
							}
						}
					}
					return !found
				})
				if found {
					key := s.key
					if key == "" {
						if ix, ok := parentIndex(f.body, s.node); ok {
							key = keyString(ix.Index)
						}
					}
					arg, i := -1, 0
					for _, fl := range u.ft.Params.List {
						for _, nm := range fl.Names {
							if nm.Name == s.root {
								arg = i
							}
							i++
						}
						if len(fl.Names) == 0 {
							i++
						}
					}
					summaries[short] = summary{mtype: s.mtype, kind: s.kind, key: key, arg: arg}
					break
				}
			}
		}
	}
}

// readCRDScopes records spec.names.kind -> spec.scope from CustomResourceDefinition manifests.
func readCRDScopes(p string, info os.FileInfo) {
	if info.Size() > 2<<20 {
		return
	}
	b, err := os.ReadFile(p)
	if err != nil || !bytes.Contains(b, []byte("CustomResourceDefinition")) {
		return
	}
	for _, doc := range strings.Split(string(b), "\n---") {
		if !strings.Contains(doc, "kind: CustomResourceDefinition") {
			continue
		}
		kind, scope := "", ""
		for _, ln := range strings.Split(doc, "\n") {
			t := strings.TrimSpace(ln)
			if strings.HasPrefix(t, "kind:") && !strings.Contains(t, "CustomResourceDefinition") && kind == "" {
				kind = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "kind:")), `"'`)
			}
			if strings.HasPrefix(t, "scope:") && scope == "" {
				scope = strings.Trim(strings.TrimSpace(strings.TrimPrefix(t, "scope:")), `"'`)
			}
		}
		if kind != "" && (scope == "Namespaced" || scope == "Cluster") {
			crdScopes[kind] = scope
		}
	}
}

func skipDir(b string) bool {
	switch b {
	case "vendor", "e2e", "test", "tests", "hack", "testdata", "third_party":
		return true
	}
	return strings.HasPrefix(b, ".")
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: mtrace <repo-dir> > candidates.json")
		os.Exit(2)
	}
	root = os.Args[1]
	var units []funcUnit
	filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			if p != root && skipDir(info.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") {
			readCRDScopes(p, info)
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(p, "zz_generated") {
			return nil
		}
		dir := filepath.Dir(p)
		file, err := parser.ParseFile(fset, p, nil, parser.ParseComments)
		if err != nil || ast.IsGenerated(file) {
			return nil
		}
		file.Comments = nil // only needed for IsGenerated
		for _, d := range file.Decls {
			if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST {
				for _, sp := range g.Specs {
					vs := sp.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								if v, err := strconv.Unquote(lit.Value); err == nil && strings.Contains(v, "/") {
									consts[n.Name] = v
								}
							}
						}
					}
				}
			}
		}
		for _, d := range file.Decls { // struct field types, for h.secrets / infra.meta
			g, ok := d.(*ast.GenDecl)
			if !ok || g.Tok != token.TYPE {
				continue
			}
			for _, sp := range g.Specs {
				ts := sp.(*ast.TypeSpec)
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, fl := range st.Fields.List {
					k := kindOf(fl.Type)
					if k == "" {
						continue
					}
					names := []string{k} // embedded field: accessed by its type name
					if len(fl.Names) > 0 {
						names = nil
						for _, n := range fl.Names {
							names = append(names, n.Name)
						}
					}
					for _, n := range names {
						setAmbiguous(fieldTypes, dir+"|"+ts.Name.Name+"."+n, k)
						setAmbiguous(fieldTypes, "|"+ts.Name.Name+"."+n, k)
					}
				}
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch d := n.(type) {
			case *ast.FuncDecl:
				if d.Body != nil {
					name := d.Name.Name
					if d.Recv != nil && len(d.Recv.List) > 0 {
						name = kindOf(d.Recv.List[0].Type) + "." + name
					}
					units = append(units, funcUnit{name, dir, d.Type, d.Body, true})
					short := d.Name.Name
					if d.Type.Results != nil && len(d.Type.Results.List) > 0 && !selectSinks[short] && !mutateSinks[short] {
						// any object-like result type; names shared by functions with different results become ambiguous
						if k := kindOf(d.Type.Results.List[0].Type); k != "" && k[0] >= 'A' && k[0] <= 'Z' && k != "Context" {
							setAmbiguous(retKinds, short, k)
						}
					}
				}
			case *ast.FuncLit:
				units = append(units, funcUnit{"func@" + loc(d), dir, d.Type, d.Body, false})
			}
			return true
		})
		return nil
	})

	summarize(units)

	cands := []Candidate{}
	nSrc := 0
	for _, u := range units {
		f := newFn(u.name, u.dir, u.ft, u.body)
		nSrc += len(findSources(f))
		analyse(f, &cands)
	}
	seen := map[string]bool{}
	dedup := []Candidate{}
	for _, c := range cands {
		k := c.SinkLoc + "|" + c.Pattern + "|" + c.MetadataType
		if !seen[k] {
			seen[k] = true
			dedup = append(dedup, c)
		}
	}
	cands = dedup
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].Score != cands[j].Score {
			return cands[i].Score > cands[j].Score
		}
		return cands[i].SinkLoc < cands[j].SinkLoc
	})
	fmt.Fprintf(os.Stderr, "metadata_sources=%d helpers=%d candidates=%d\n", nSrc, len(summaries), len(cands))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(cands)
}
