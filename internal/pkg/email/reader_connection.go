package email

import (
	"context"
	"unsafe"

	"github.com/endorses/lippycat/internal/pkg/capture"
	"github.com/endorses/lippycat/internal/pkg/reassembly"
	"github.com/google/gopacket"
)

type mailReaderFactoryOptions struct {
	protocol         string
	ctx              context.Context
	limit, bodyLimit int
	captureBody      bool
	smtp             SMTPMessageHandler
	imap             IMAPMessageHandler
	pop3             POP3MessageHandler
	server           func(uint16) bool
}

func (o *mailReaderOwner) connection(workers *emailWorkerLifecycle, network, transport gopacket.Flow, options mailReaderFactoryOptions) reassembly.Stream {
	s := o.open()
	if s == nil {
		return nil
	}
	defer s.constructed()
	id := createSessionID(network, transport)
	firstServer := options.server(emailSourcePort(transport))
	var control *SMTPControl
	var controlQuota *mailReaderQuota
	var pop3 *pop3Session
	var pop3Quota *mailReaderQuota
	cleanup := func() {
		if control != nil {
			control.Close()
			controlQuota.Release()
		}
		if pop3 != nil {
			pop3.release()
			pop3Quota.Release()
		}
	}
	s.cleanup = cleanup
	if options.protocol == "SMTP" {
		controlQuota = s.quota(false)
		var ok bool
		control, ok = NewSMTPControlRetained(options.limit, firstServer, controlQuota)
		if !ok {
			controlQuota.Release()
			s.end()
			return nil
		}
		control.session.externalOwnership = false
	}
	if options.protocol == "POP3" {
		pop3Quota = s.quota(false)
		if pop3Quota == nil || !pop3Quota.Grow(int(unsafe.Sizeof(pop3Session{}))) {
			pop3Quota.Release()
			s.end()
			return nil
		}
		pop3 = &pop3Session{quota: pop3Quota}
	}
	connection := workers.connectionWithRetention(func(reader *capture.TCPStreamReader, dir reassembly.TCPFlowDirection) func() {
		quota := s.quota(true)
		startup := smtpParserStartupBytes
		if options.protocol == "IMAP" {
			startup = mailIMAPStartupBytes
		}
		if options.protocol == "POP3" {
			startup = mailPOP3StartupBytes
		}
		retained := newMailParserRetention(quota, startup)
		if retained == nil {
			s.noteFailure("parser")
			return nil
		}
		net, ports := emailDirectionalFlows(network, transport, dir)
		server := options.server(emailSourcePort(ports))
		switch options.protocol {
		case "SMTP":
			facade := &smtpStreamFactory{handler: options.smtp, captureBody: options.captureBody, maxBodySize: options.bodyLimit, maxPendingBytes: options.limit, parserRetentionRequired: true}
			parser := createSMTPStream(reader, options.ctx, facade, net, ports.Reverse(), server, id)
			parser.retention, parser.session = retained, control.session
			return func() {
				if parser.run() == smtpRunFailed {
					s.fail("parser")
				}
			}
		case "IMAP":
			facade := &imapStreamFactory{handler: options.imap, maxPendingBytes: options.limit}
			parser := createIMAPStream(reader, options.ctx, facade, net, ports.Reverse(), server, id)
			parser.retention = retained
			return func() {
				parser.run()
				if parser.parserFailed {
					s.fail("parser")
				}
			}
		default:
			facade := &pop3StreamFactory{handler: options.pop3, captureBody: options.captureBody, maxBodySize: options.bodyLimit, maxPendingBytes: options.limit}
			parser := createPOP3Stream(reader, options.ctx, facade, net, ports.Reverse(), server, id)
			parser.retention, parser.session = retained, pop3
			return func() {
				parser.run()
				if parser.parserFailed {
					s.fail("parser")
				}
			}
		}
	}, func(reassembly.TCPFlowDirection) capture.TCPReaderRetention { return s.quota(true) }, s.fail, func() { s.noteFailure("worker_limit") })
	if connection == nil {
		s.end()
		return nil
	}
	native := connection.(*capture.TCPStreamConnection)
	s.bind(native, cleanup)
	if control != nil {
		connection = newSMTPConnection(native, control.session, firstServer)
	}
	if pop3 != nil {
		connection = newPOP3Connection(native, pop3, firstServer, options.limit)
	}
	return &mailReaderConnection{Stream: connection, owner: s}
}

const mailIMAPStartupBytes = smtpParserStartupBytes + int(unsafe.Sizeof(IMAPStream{})) + int(unsafe.Sizeof(IMAPParser{}))
const mailPOP3StartupBytes = smtpParserStartupBytes + int(unsafe.Sizeof(POP3Stream{})) + int(unsafe.Sizeof(POP3Parser{}))
