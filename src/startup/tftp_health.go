package startup

import "github.com/webappsgo/redxt/src/health"

const tftpHealthCheckKey = "tftp_listener"

func (s *Server) registerTFTPHealthCheck() {
	if s.Config == nil || !s.Config.TFTP.Enabled {
		s.tftpHealthReady.Store(false)
		health.Unregister(tftpHealthCheckKey)
		return
	}

	s.tftpHealthReady.Store(s.TFTP != nil)
	health.Unregister(tftpHealthCheckKey)
	if err := health.Register(tftpHealthCheckKey, false, func() string {
		if s.tftpHealthReady.Load() {
			return health.CheckOK
		}
		return health.CheckError
	}); err != nil && s.Log != nil {
		s.Log.Warnf("Registering TFTP health check: %v", err)
	}
}
