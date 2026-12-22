package ftpserver

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/textproto"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestAClientThatWaitsForItsReplyIsNotIdle: the idle timer may go off at any
// moment of a transfer, before its data connection is open and after it is
// closed too. Only a client that has its reply and then says nothing for the
// whole idle time is told to go.
func TestAClientThatWaitsForItsReplyIsNotIdle(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()

	replies := &bytes.Buffer{}
	handler := &clientHandler{
		conn:   near,
		writer: bufio.NewWriter(replies),
		server: &FtpServer{settings: &Settings{IdleTimeout: 1}},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}

	handler.setWorking(true)
	require.False(t, handler.handleTimeout(os.ErrDeadlineExceeded), "disconnected while its transfer was at work")

	handler.setWorking(false)
	require.False(t, handler.handleTimeout(os.ErrDeadlineExceeded), "disconnected right after the reply")
	require.Empty(t, replies.String())

	handler.answered = time.Now().Add(-2 * time.Second)
	require.True(t, handler.handleTimeout(os.ErrDeadlineExceeded), "an idle client stayed")
	require.Contains(t, replies.String(), "421 command timeout")
}

// TestIdleTimeCountsFromTheReply: after a long transfer a client has the whole
// idle time for its next command, not what the transfer left of it.
func TestIdleTimeCountsFromTheReply(t *testing.T) {
	server := NewTestServerWithTestDriver(t, &TestServerDriver{Settings: &Settings{IdleTimeout: 3}})

	conn, err := net.DialTimeout("tcp", server.Addr(), 5*time.Second)
	require.NoError(t, err)

	defer func() { _ = conn.Close() }()

	control := textproto.NewConn(conn)
	ask := func(code int, line string) string {
		t.Helper()
		require.NoError(t, control.PrintfLine("%s", line))

		_, answer, err := control.ReadResponse(code)
		require.NoError(t, err, line)

		return answer
	}

	_, _, err = control.ReadResponse(StatusServiceReady)
	require.NoError(t, err)
	ask(StatusUserOK, "USER "+authUser)
	ask(StatusUserLoggedIn, "PASS "+authPass)
	ask(StatusOK, "TYPE I")

	transfer := func(command string, body func(net.Conn)) {
		t.Helper()

		answer := ask(StatusEnteringEPSV, "EPSV")
		port := answer[bytes.IndexByte([]byte(answer), '|')+3:]
		port = port[:bytes.IndexByte([]byte(port), '|')]
		host, _, err := net.SplitHostPort(server.Addr())
		require.NoError(t, err)
		require.NoError(t, control.PrintfLine("%s", command))

		data, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 5*time.Second)
		require.NoError(t, err)

		_, _, err = control.ReadResponse(StatusFileStatusOK)
		require.NoError(t, err)
		body(data)
		require.NoError(t, data.Close())

		_, _, err = control.ReadResponse(StatusClosingDataConn)
		require.NoError(t, err)
	}

	// The transfer takes more than a second, and the pause after it ends well
	// after the three seconds that began with the command.
	transfer("STOR delay-io-slow.bin", func(data net.Conn) {
		_, err := data.Write([]byte("bytes"))
		require.NoError(t, err)
		time.Sleep(1200 * time.Millisecond)
	})
	time.Sleep(2 * time.Second)
	ask(StatusOK, "NOOP")
}
