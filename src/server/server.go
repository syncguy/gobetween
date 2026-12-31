package server

/**
 * server.go - server creator
 *
 * @author Illarion Kovalchuk
 * @author Yaroslav Pogrebnyak <yyyaroslav@gmail.com>
 */

import (
	"errors"

	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/core"
	"github.com/yyyar/gobetween/server/tcp"
	"github.com/yyyar/gobetween/server/modules/access"
	"github.com/yyyar/gobetween/server/modules/approval"
	"github.com/yyyar/gobetween/server/udp"
)

/**
 * Creates new Server based on cfg.Protocol
 */
func New(name string, cfg config.Server) (core.Server, error) {
	return NewWithAccess(name, cfg, nil, nil)
}

func NewWithAccess(name string, cfg config.Server, policy *access.Policy, approver *approval.Client) (core.Server, error) {
	switch cfg.Protocol {
	case "tls", "tcp":
		return tcp.NewWithAccess(name, cfg, policy, approver)
	case "udp":
		return udp.NewWithAccess(name, cfg, policy)
	default:
		return nil, errors.New("Can't create server for protocol " + cfg.Protocol)
	}
}
