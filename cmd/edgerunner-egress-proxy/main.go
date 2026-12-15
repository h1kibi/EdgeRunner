package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/egressproxy"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return fmt.Errorf("规则不能为空")
	}
	*s = append(*s, value)
	return nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "监听地址，默认仅绑定回环地址")
	auditPath := flag.String("audit-log", "", "JSONL 审计日志路径；留空时只写标准错误")
	resolverTimeout := flag.Duration("resolver-timeout", 5*time.Second, "单个主机名解析超时")
	var allowDomains, denyDomains, allowCIDRs, denyCIDRs, blockedHosts stringList
	flag.Var(&allowDomains, "allow-domain", "允许的域名（可重复；.example.com 表示子域）")
	flag.Var(&denyDomains, "deny-domain", "拒绝的域名（可重复；deny 优先）")
	flag.Var(&allowCIDRs, "allow-cidr", "允许的 CIDR（可重复）")
	flag.Var(&denyCIDRs, "deny-cidr", "拒绝的 CIDR（可重复；deny 优先）")
	flag.Var(&blockedHosts, "blocked-host", "额外永远拒绝的主机/后缀（可重复）")
	flag.Parse()

	policy, err := egressproxy.NewPolicy(egressproxy.PolicyConfig{
		AllowedDomains: allowDomains, DeniedDomains: denyDomains,
		AllowedCIDRs: allowCIDRs, DeniedCIDRs: denyCIDRs,
		BlockedHosts: blockedHosts,
	})
	if err != nil {
		log.Fatalf("[egress-proxy] 策略无效: %v", err)
	}
	auditFile := os.Stderr
	var closeAudit func() error
	if strings.TrimSpace(*auditPath) != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatalf("[egress-proxy] 打开审计日志失败: %v", err)
		}
		auditFile = f
		closeAudit = f.Close
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("[egress-proxy] 监听失败: %v", err)
	}
	resolver := egressproxy.SystemResolver
	if *resolverTimeout > 0 {
		resolver = func(ctx context.Context, host string) ([]net.IP, error) {
			rctx, cancel := context.WithTimeout(ctx, *resolverTimeout)
			defer cancel()
			return egressproxy.SystemResolver(rctx, host)
		}
	}
	proxy, err := egressproxy.NewProxy(egressproxy.ProxyOptions{
		Policy: policy, Listener: ln, Audit: egressproxy.NewAuditWriter(auditFile),
		Resolver: resolver, Logf: func(format string, args ...any) { log.Printf(format, args...) },
	})
	if err != nil {
		_ = ln.Close()
		log.Fatalf("[egress-proxy] 初始化失败: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.Printf("[egress-proxy] 监听 %s（默认拒绝，审计写入 JSONL）", ln.Addr())
	if err := proxy.Serve(ctx); err != nil {
		log.Printf("[egress-proxy] 服务退出: %v", err)
	}
	if closeAudit != nil {
		_ = closeAudit()
	}
}
