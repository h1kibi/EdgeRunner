package agent

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// controlPoint 描述一次认证成功后可以复用的入口。登记把动作固化成资产与
// 立足点台账，后续意图按网络域、入口实例和权限复用入口。
type controlPoint struct {
	Kind         string
	Host         string
	Port         int
	Service      string
	Username     string
	Privilege    string
	Pivot        string
	PivotEpoch   int64
	Fingerprint  string
	Note         string
	CredentialID int64
}

// controlPointRegistration 是登记后的账面值。ViaFootholdID 只在目标经跳板
// 成功认证时存在；直接连接为 0，资产归属对应任务直连网络域。
type controlPointRegistration struct {
	AssetID       int64
	FootholdID    int64
	NetworkZone   string
	ViaAssetID    int64
	ViaFootholdID int64
	// CapabilityID is the held capability proven by this registration. An empty
	// value with CapabilityError set means the access succeeded but the ledger
	// write failed; it must be reported instead of reading as a clean success.
	CapabilityID    int64
	CapabilityError string
}

func sshEntryFingerprint(username, host string, port int) string {
	return fmt.Sprintf("ssh|%s|%s|%d", strings.TrimSpace(username), strings.ToLower(strings.TrimSpace(host)), port)
}

func dbEntryFingerprint(kind, username, host string, port int) string {
	return fmt.Sprintf("db|%s|%s|%s|%d",
		strings.ToLower(strings.TrimSpace(kind)), strings.TrimSpace(username),
		strings.ToLower(strings.TrimSpace(host)), port)
}

// registerControlPoint 创建或刷新一次成功认证对应的资产与 active 立足点。
// 经跳板的目标必须命中当前实例的立足点台账；未命中时返回错误，避免把
// 只能经跳板到达的地址写成直连归属。
func (t *ToolSet) registerControlPoint(cp controlPoint) (controlPointRegistration, error) {
	if t.taskID <= 0 {
		return controlPointRegistration{}, errors.New("控制面登记需要任务上下文")
	}
	if t.as == nil || t.footholds == nil {
		return controlPointRegistration{}, errors.New("资产或立足点账本未配置")
	}
	host := strings.TrimSpace(cp.Host)
	if host == "" {
		return controlPointRegistration{}, errors.New("控制面登记缺少 host")
	}
	kind := strings.TrimSpace(cp.Kind)
	if kind == "" {
		return controlPointRegistration{}, errors.New("控制面登记缺少 kind")
	}
	if cp.Port <= 0 {
		return controlPointRegistration{}, errors.New("控制面登记缺少有效端口")
	}
	pivot := strings.TrimSpace(cp.Pivot)
	var zone string
	var viaAssetID, viaFootholdID int64
	if pivot != "" {
		zone, viaAssetID, viaFootholdID = t.footholdZone(pivot, cp.PivotEpoch)
		if zone == "" {
			return controlPointRegistration{}, fmt.Errorf("跳板 %q 没有当前实例的立足点台账，无法确定网络域", pivot)
		}
	}
	assetID, err := t.upsertControlAsset(host, cp.Port, cp.Service, zone, viaAssetID, viaFootholdID)
	if err != nil {
		return controlPointRegistration{}, err
	}
	privilege := strings.TrimSpace(cp.Privilege)
	if privilege == "" {
		privilege = "user"
	}
	fingerprint := strings.TrimSpace(cp.Fingerprint)
	if fingerprint == "" {
		fingerprint = kind + "|" + strings.ToLower(host) + "|" + strconv.Itoa(cp.Port)
	}
	row, err := t.footholds.UpsertTaskFoothold(db.TaskFoothold{
		TaskID: t.taskID, AssetID: assetID, Kind: kind, Privilege: privilege,
		PivotName: pivot, State: "active", HealthNote: strings.TrimSpace(cp.Note),
		InstanceEpoch: cp.PivotEpoch, EntryFingerprint: fingerprint,
	})
	if err != nil {
		return controlPointRegistration{}, err
	}
	if zone == "" {
		zone = t.controlAssetZone(host)
	}
	reg := controlPointRegistration{
		AssetID: assetID, FootholdID: row.ID, NetworkZone: zone,
		ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
	}
	// A proven control point is the deterministic source of a held capability.
	// The foothold row is already persisted, so its id is a stable evidence ref;
	// a ledger failure is reported in the result without discarding the access.
	if capability, _, capErr := t.controlPointCapability(cp, reg); capErr != nil {
		reg.CapabilityError = capErr.Error()
		logAccessCapabilityFailure(t.taskID, "control_point", capErr)
	} else {
		reg.CapabilityID = capability.ID
	}
	return reg, nil
}

// upsertControlAsset records the authenticated endpoint with the asset store's
// IP/domain split and the network zone that proves how it was reached.
func (t *ToolSet) upsertControlAsset(host string, port int, service, zone string, viaAssetID, viaFootholdID int64) (int64, error) {
	host = strings.TrimSpace(host)
	service = strings.ToLower(strings.TrimSpace(service))
	if ip := net.ParseIP(host); ip != nil {
		return t.as.UpsertIP(db.UpsertIPReq{
			IP: ip.String(), OpenPorts: []db.PortService{{Port: port, Service: service}},
			TaskID: t.taskID, NetworkZone: zone,
			ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
		})
	}
	domain := db.DomainKey(host)
	if domain == "" {
		return 0, errors.New("控制面登记的主机为空")
	}
	if service == "" {
		service = "unknown"
	}
	return t.as.UpsertOtherService(db.UpsertOtherServiceReq{
		Domain: domain, Port: port, ServiceName: service,
		TaskID: t.taskID, NetworkZone: zone,
		ViaAssetID: viaAssetID, ViaFootholdID: viaFootholdID,
	})
}

// controlAssetZone resolves the zone a direct control point lands in. Public
// targets stay global; private ones are task-scoped direct.
func (t *ToolSet) controlAssetZone(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return db.ResolveAssetNetworkZone("", t.taskID, 0, "", ip.String(), "")
	}
	return db.ResolveAssetNetworkZone("", t.taskID, 0, db.DomainKey(host), "", "")
}
