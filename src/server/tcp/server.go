package tcp

/**
 * server.go - proxy server implementation
 *
 * @author Yaroslav Pogrebnyak <yyyaroslav@gmail.com>
 */

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"time"

	"github.com/yyyar/gobetween/balance"
	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/core"
	"github.com/yyyar/gobetween/discovery"
	"github.com/yyyar/gobetween/healthcheck"
	"github.com/yyyar/gobetween/logging"
	"github.com/yyyar/gobetween/server/modules/access"
	"github.com/yyyar/gobetween/server/modules/approval"
	"github.com/yyyar/gobetween/server/scheduler"
	"github.com/yyyar/gobetween/stats"
	"github.com/yyyar/gobetween/utils"
	"github.com/yyyar/gobetween/utils/proxyprotocol"
	tlsutil "github.com/yyyar/gobetween/utils/tls"
	"github.com/yyyar/gobetween/utils/tls/sni"
)

/**
 * Server listens for client connections and
 * proxies it to backends
 */
type admission struct {
	ctx *core.TcpContext
	deadline time.Time
}

type Server struct {

	/* Server friendly name */
	name string

	/* Listener */
	listener net.Listener

	/* Configuration */
	cfg config.Server

	/* Scheduler deals with discovery, balancing and healthchecks */
	scheduler scheduler.Scheduler

	/* Current clients connection */
	clients map[string]net.Conn

	/* Stats handler */
	statsHandler *stats.Handler

	/* ----- channels ----- */

	/* Channel for new connections */
	connect chan admission

	/* Channel for dropping connections or connectons to drop */
	disconnect chan (net.Conn)

	/* Stop channel */
	stop chan bool

	/* Tls config used to connect to backends */
	backendsTlsConfg *tls.Config

	/* Tls config used for incoming connections */
	tlsConfig *tls.Config

	/* Get certificate filled by external service */
	GetCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)

	/* ----- modules ----- */

	/* Access module checks if client is allowed to connect */
	access *access.Access
	policy *access.Policy
	approver *approval.Client
	admissionCtx context.Context
	admissionCancel context.CancelFunc
}

/**
 * Creates new server instance
 */
func New(name string, cfg config.Server) (*Server, error) {
	return NewWithAccess(name, cfg, nil, nil)
}

func NewWithAccess(name string, cfg config.Server, policy *access.Policy, approver *approval.Client) (*Server, error) {
	if policy != nil && policy.HasAsk() && approver == nil { return nil, errors.New("missing approval endpoint") }

	log := logging.For("server")

	var err error = nil
	statsHandler := stats.NewHandler(name)

	// Create server
	server := &Server{
		name:         name,
		cfg:          cfg,
		stop:         make(chan bool),
		disconnect:   make(chan net.Conn),
		connect:      make(chan admission),
		clients:      make(map[string]net.Conn),
		statsHandler: statsHandler,
		scheduler: scheduler.Scheduler{
			Balancer:     balance.New(cfg.Sni, cfg.Balance),
			Discovery:    discovery.New(cfg.Discovery.Kind, *cfg.Discovery),
			Healthcheck:  healthcheck.New(cfg.Healthcheck.Kind, *cfg.Healthcheck),
			StatsHandler: statsHandler,
		},
	}

	server.policy = policy
	server.approver = approver
	if policy != nil { server.admissionCtx, server.admissionCancel = context.WithCancel(context.Background()) }

	/* Add legacy access if needed */
	if policy == nil && cfg.Access != nil {
		server.access, err = access.NewAccess(cfg.Access)
		if err != nil {
			return nil, err
		}
	}

	/* Add tls configs if needed */

	server.backendsTlsConfg, err = tlsutil.MakeBackendTLSConfig(cfg.BackendsTls)
	if err != nil {
		return nil, err
	}

	log.Info("Creating '", name, "': ", cfg.Bind, " ", cfg.Balance, " ", cfg.Discovery.Kind, " ", cfg.Healthcheck.Kind)

	return server, nil
}

/**
 * Returns current server configuration
 */
func (this *Server) Cfg() config.Server {
	return this.cfg
}

/**
 * Start server
 */
func (this *Server) Start() error {

	var err error
	this.tlsConfig, err = tlsutil.MakeTlsConfig(this.cfg.Tls, this.GetCertificate)
	if err != nil {
		return err
	}

	go func() {

		for {
			select {
			case client := <-this.disconnect:
				this.HandleClientDisconnect(client)

			case next := <-this.connect:
				if this.policy != nil && (this.admissionCtx.Err() != nil || (!next.deadline.IsZero() && !time.Now().Before(next.deadline))) {
					_ = next.ctx.Conn.Close()
					continue
				}
				this.HandleClientConnect(next.ctx)

			case <-this.stop:
				if this.admissionCancel != nil { this.admissionCancel() }
				this.scheduler.Stop()
				this.statsHandler.Stop()
				if this.listener != nil {
					this.listener.Close()
					for _, conn := range this.clients {
						conn.Close()
					}
				}
				this.clients = make(map[string]net.Conn)
				return
			}
		}
	}()

	// Start stats handler
	this.statsHandler.Start()

	// Start scheduler
	this.scheduler.Start()

	// Start listening
	if err := this.Listen(); err != nil {
		this.Stop()
		return err
	}

	return nil
}

/**
 * Handle client disconnection
 */
func (this *Server) HandleClientDisconnect(client net.Conn) {
	client.Close()
	delete(this.clients, client.RemoteAddr().String())
	this.statsHandler.Connections <- uint(len(this.clients))
}

/**
 * Handle new client connection
 */
func (this *Server) HandleClientConnect(ctx *core.TcpContext) {
	client := ctx.Conn
	log := logging.For("server")
	if this.policy != nil && this.admissionCtx.Err() != nil { _ = client.Close(); return }

	if *this.cfg.MaxConnections != 0 && len(this.clients) >= *this.cfg.MaxConnections {
		log.Warn("Too many connections to ", this.cfg.Bind)
		client.Close()
		return
	}

	this.clients[client.RemoteAddr().String()] = client
	this.statsHandler.Connections <- uint(len(this.clients))
	go func() {
		this.handle(ctx)
		this.disconnect <- client
	}()
}

/**
 * Stop, dropping all connections
 */
func (this *Server) Stop() {

	log := logging.For("server.Listen")
	log.Info("Stopping ", this.name)

	// Cancel waiting approvals before the scheduler begins stopping.
	if this.admissionCancel != nil { this.admissionCancel() }
	this.stop <- true
}

func (this *Server) wrap(conn net.Conn, sniEnabled bool) {
	log := logging.For("server.Listen.wrap")

	var hostname string
	var err error

	if sniEnabled {
		var sniConn net.Conn
		sniConn, hostname, err = sni.Sniff(conn, utils.ParseDurationOrDefault(this.cfg.Sni.ReadTimeout, time.Second*2))

		if err != nil {
			log.Error("Failed to get / parse ClientHello for sni: ", err)
			conn.Close()
			return
		}

		conn = sniConn
	}

	if this.tlsConfig != nil {
		conn = tls.Server(conn, this.tlsConfig)
	}

	next := admission{ctx: &core.TcpContext{hostname, conn}}
	if this.policy == nil {
		this.connect <- next
		return
	}

	// Strict admission runs prior to registration in clients / max_connections.
	// It never reads stream payload or opens a backend connection.
	if this.admissionCtx.Err() != nil { _ = conn.Close(); return }
	addr, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok { _ = conn.Close(); return }
	lookup := func() net.HardwareAddr { return access.PeerMAC(conn) }
	switch this.policy.DecideWithMAC(&addr.IP, lookup) {
	case access.Allow:
	case access.Ask:
		log.Info("Approval requested for ", this.name, " from ", addr)
		deadline, err := this.approver.Authorize(this.admissionCtx, this.name, conn.LocalAddr().String(), addr.String())
		if err != nil {
			log.Info("Approval not granted for ", this.name, " from ", addr, ": ", err)
			_ = conn.Close()
			return
		}
		// Re-evaluate after the operator waits, including a fresh MAC lookup
		// for any qualified IP. An old approval must not bypass the guard.
		if this.policy.DecideWithMAC(&addr.IP, lookup) != access.Ask {
			log.Info("Access denied after approval for ", this.name, " from ", addr)
			_ = conn.Close()
			return
		}
		next.deadline = deadline
		log.Info("Approval granted for ", this.name, " from ", addr)
	default:
		log.Info("Access denied for ", this.name, " from ", addr)
		_ = conn.Close()
		return
	}
	var expires <-chan time.Time
	if !next.deadline.IsZero() {
		if !time.Now().Before(next.deadline) { _ = conn.Close(); return }
		timer := time.NewTimer(time.Until(next.deadline))
		defer timer.Stop()
		expires = timer.C
	}
	select {
	case <-this.admissionCtx.Done():
		_ = conn.Close()
	case <-expires:
		_ = conn.Close()
	case this.connect <- next:
		// The receiving loop revalidates expiry/cancellation and active limits.
	}

}

/**
 * Listen on specified port for a connections
 */
func (this *Server) Listen() (err error) {

	log := logging.For("server.Listen")

	// create tcp listener
	this.listener, err = net.Listen("tcp", this.cfg.Bind)

	if err != nil {
		log.Error("Error starting ", this.cfg.Protocol+" server: ", err)
		return err
	}

	sniEnabled := this.cfg.Sni != nil

	go func() {
		for {
			conn, err := this.listener.Accept()

			if err != nil {
				log.Error(err)
				return
			}

			go this.wrap(conn, sniEnabled)
		}
	}()

	return nil
}

/**
 * Handle incoming connection and prox it to backend
 */
func (this *Server) handle(ctx *core.TcpContext) {
	clientConn := ctx.Conn
	log := logging.For("server.handle [" + this.cfg.Bind + "]")

	if this.policy != nil && this.admissionCtx.Err() != nil { return }

	/* Check legacy access if needed. Strict admission already happened in wrap. */
	if this.access != nil {
		if !this.access.AllowsWithMAC(&clientConn.RemoteAddr().(*net.TCPAddr).IP, func() net.HardwareAddr { return access.PeerMAC(clientConn) }) {
			log.Debug("Client disallowed to connect ", clientConn.RemoteAddr())
			clientConn.Close()
			return
		}
	}

	log.Debug("Accepted ", clientConn.RemoteAddr(), " -> ", this.listener.Addr())

	/* Find out backend for proxying */
	var err error
	backend, err := this.scheduler.TakeBackend(ctx)
	if err != nil {
		log.Error(err, "; Closing connection: ", clientConn.RemoteAddr())
		return
	}

	/* Connect to backend */
	if this.policy != nil && this.admissionCtx.Err() != nil { return }
	var backendConn net.Conn

	if this.cfg.BackendsTls != nil {
		backendConn, err = tls.DialWithDialer(&net.Dialer{
			Timeout: utils.ParseDurationOrDefault(*this.cfg.BackendConnectionTimeout, 0),
		}, "tcp", backend.Address(), this.backendsTlsConfg)

	} else {
		backendConn, err = net.DialTimeout("tcp", backend.Address(), utils.ParseDurationOrDefault(*this.cfg.BackendConnectionTimeout, 0))
	}

	if err != nil {
		this.scheduler.IncrementRefused(*backend)
		log.Error(err)
		return
	}
	this.scheduler.IncrementConnection(*backend)
	defer this.scheduler.DecrementConnection(*backend)

	/* Send proxy protocol header if configured */
	if this.cfg.ProxyProtocol != nil {
		switch this.cfg.ProxyProtocol.Version {
		case "1":
			log.Debug("Sending proxy_protocol v1 header ", clientConn.RemoteAddr(), " -> ", this.listener.Addr(), " -> ", backendConn.RemoteAddr())
			err := proxyprotocol.SendProxyProtocolV1(clientConn, backendConn)
			if err != nil {
				log.Error(err)
				return
			}
		default:
			log.Error("Unsupported proxy_protocol version " + this.cfg.ProxyProtocol.Version + ", aborting connection")
			return
		}
	}

	/* ----- Stat proxying ----- */

	log.Debug("Begin ", clientConn.RemoteAddr(), " -> ", this.listener.Addr(), " -> ", backendConn.RemoteAddr())
	cs := proxy(clientConn, backendConn, utils.ParseDurationOrDefault(*this.cfg.BackendIdleTimeout, 0))
	bs := proxy(backendConn, clientConn, utils.ParseDurationOrDefault(*this.cfg.ClientIdleTimeout, 0))

	isTx, isRx := true, true
	for isTx || isRx {
		select {
		case s, ok := <-cs:
			isRx = ok
			if !ok {
				cs = nil
				continue
			}
			this.scheduler.IncrementRx(*backend, s.CountWrite)
		case s, ok := <-bs:
			isTx = ok
			if !ok {
				bs = nil
				continue
			}
			this.scheduler.IncrementTx(*backend, s.CountWrite)
		}
	}

	log.Debug("End ", clientConn.RemoteAddr(), " -> ", this.listener.Addr(), " -> ", backendConn.RemoteAddr())
}
