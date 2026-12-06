// SPDX-License-Identifier: GPL-3.0-only
#define _GNU_SOURCE
#include <assert.h>
#include <dbus/dbus.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "libseat.h"
#include "protocol.h"

static void exact(int fd, void *p, size_t n) {
	while (n) { ssize_t count = read(fd, p, n); assert(count > 0); p = (char *)p + count; n -= (size_t)count; }
}
static void bytes(int fd, const void *p, size_t n) { assert(write(fd, p, n) == (ssize_t)n); }
static void response(int fd, uint16_t op) { struct proto_header h = {.opcode = op}; bytes(fd, &h, sizeof h); }
static void wire(int fd) {
	struct proto_header h;
	exact(fd, &h, sizeof h); assert(h.opcode == CLIENT_OPEN_SEAT && h.size == 0);
	const char name[] = "seat0";
	int enabled = 0;
	struct proto_server_seat_opened opened = {.seat_name_len = sizeof name};
	h = (struct proto_header){.opcode = SERVER_SEAT_OPENED, .size = sizeof opened + sizeof name};
	bytes(fd, &h, sizeof h); bytes(fd, &opened, sizeof opened); bytes(fd, name, sizeof name);
	/* Initially disabled. A ping proves libseat did not invent enable. */
	for (;;) {
		exact(fd, &h, sizeof h);
		switch (h.opcode) {
		case CLIENT_PING: response(fd, SERVER_PONG); response(fd, SERVER_ENABLE_SEAT); enabled = 1; break;
		case CLIENT_SWITCH_SESSION: {
			struct proto_client_switch_session req;
			assert(h.size == sizeof req); exact(fd, &req, sizeof req);
			if (enabled && req.session == 2) {
				response(fd, SERVER_SESSION_SWITCHED);
			} else {
				assert(req.session == 2 || req.session == 64);
				struct proto_server_error error = {.error_code = enabled ? EINVAL : EACCES};
				struct proto_header rh = {.opcode = SERVER_ERROR, .size = sizeof error};
				bytes(fd, &rh, sizeof rh); bytes(fd, &error, sizeof error);
			}
			break;
		}
		case CLIENT_OPEN_DEVICE: {
			struct proto_client_open_device req; exact(fd, &req, sizeof req);
			assert(req.path_len <= MAX_PATH_LEN && h.size == sizeof req + req.path_len);
			char path[MAX_PATH_LEN]; exact(fd, path, req.path_len); assert(strcmp(path, "/dev/null") == 0);
			struct proto_server_device_opened reply = {.device_id = 7};
			struct proto_header rh = {.opcode = SERVER_DEVICE_OPENED, .size = sizeof reply};
			struct iovec iov[] = {{&rh, sizeof rh}, {&reply, sizeof reply}};
			union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } c = {0};
			struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 2, .msg_control = c.data, .msg_controllen = sizeof c};
			int device = open("/dev/null", O_RDONLY | O_CLOEXEC); assert(device >= 0);
			struct cmsghdr *rights = CMSG_FIRSTHDR(&msg); rights->cmsg_level = SOL_SOCKET; rights->cmsg_type = SCM_RIGHTS; rights->cmsg_len = CMSG_LEN(sizeof device);
			memcpy(CMSG_DATA(rights), &device, sizeof device);
			assert(sendmsg(fd, &msg, 0) == (ssize_t)(sizeof rh + sizeof reply)); close(device); break;
		}
		case CLIENT_CLOSE_DEVICE: {
			struct proto_client_close_device req; exact(fd, &req, sizeof req); assert(req.device_id == 7);
			response(fd, SERVER_DEVICE_CLOSED); response(fd, SERVER_DISABLE_SEAT); break;
		}
		case CLIENT_DISABLE_SEAT: response(fd, SERVER_SEAT_DISABLED); break;
		case CLIENT_CLOSE_SEAT: response(fd, SERVER_SEAT_CLOSED); return;
		default: abort();
		}
	}
}
static void service(int ready, int reject, uint64_t expected_cookie) {
	alarm(20);
	DBusConnection *bus = dbus_connection_open_private(getenv("DBUS_SESSION_BUS_ADDRESS"), NULL);
	assert(bus && dbus_bus_register(bus, NULL));
	dbus_connection_set_exit_on_disconnect(bus, FALSE);
	assert(dbus_bus_request_name(bus, "org.SGLogin.SeatContextd", DBUS_NAME_FLAG_DO_NOT_QUEUE, NULL) == DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER);
	bytes(ready, "R", 1); close(ready);
	DBusMessage *request = NULL;
	while (!request) {
		assert(dbus_connection_read_write(bus, 100));
		DBusMessage *m;
		while ((m = dbus_connection_pop_message(bus))) {
			if (dbus_message_is_method_call(m, "org.SGLogin.SeatContextd.Manager", "OpenService")) { request = m; break; }
			dbus_message_unref(m);
		}
	}
	assert(strcmp(dbus_message_get_path(request), "/org/SGLogin/SeatContextd") == 0);
	assert(dbus_message_has_signature(request, "sayh"));
	const char *selected; int authority; unsigned char *payload; int length;
	assert(dbus_message_get_args(request, NULL, DBUS_TYPE_STRING, &selected, DBUS_TYPE_ARRAY, DBUS_TYPE_BYTE, &payload, &length, DBUS_TYPE_UNIX_FD, &authority, DBUS_TYPE_INVALID));
	assert(strcmp(selected, "seat-deviced") == 0 && length == 0);
	uint64_t cookie; socklen_t size = sizeof cookie;
	assert(getsockopt(authority, SOL_SOCKET, SO_COOKIE, &cookie, &size) == 0 && cookie == expected_cookie); close(authority);
	DBusMessage *reply;
	int pair[2] = {-1, -1};
	if (reject) { reply = dbus_message_new_error(request, "org.SGLogin.SeatContextd.Error.NotAuthorized", "fixture refusal"); }
	else {
		assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
		reply = dbus_message_new_method_return(request);
		assert(dbus_message_append_args(reply, DBUS_TYPE_UNIX_FD, &pair[1], DBUS_TYPE_INVALID));
	}
	assert(reply && dbus_connection_send(bus, reply, NULL)); dbus_message_unref(reply); dbus_message_unref(request);
	if (!reject) close(pair[1]);
	dbus_connection_flush(bus);
	if (!reject) { wire(pair[0]); close(pair[0]); }
	dbus_connection_close(bus); dbus_connection_unref(bus); _exit(0);
}
struct events { int enabled, disabled; };
static void enable(struct libseat *seat, void *data) { (void)seat; ((struct events *)data)->enabled++; }
static void disable(struct libseat *seat, void *data) { ((struct events *)data)->disabled++; assert(libseat_disable_seat(seat) == 0); }
int main(void) {
	if (geteuid() != 0) return 77;
	alarm(45);
	assert(setenv("DBUS_SYSTEM_BUS_ADDRESS", getenv("DBUS_SESSION_BUS_ADDRESS"), 1) == 0);
	assert(setenv("LIBSEAT_BACKEND", "seat-contextd", 1) == 0);
	const struct libseat_seat_listener listener = {.enable_seat = enable, .disable_seat = disable};
	struct events events = {0};
	unsetenv("SEAT_CONTEXTD_AUTHORITY_FD");
	assert(libseat_open_seat(&listener, &events) == NULL);
	assert(setenv("SEAT_CONTEXTD_AUTHORITY_FD", "2", 1) == 0);
	assert(libseat_open_seat(&listener, &events) == NULL && fcntl(2, F_GETFD) >= 0);
	for (int reject = 1; reject >= 0; reject--) {
		int authority[2], ready[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, authority) == 0 && pipe(ready) == 0);
		char number[32]; snprintf(number, sizeof number, "%d", authority[0]); assert(setenv("SEAT_CONTEXTD_AUTHORITY_FD", number, 1) == 0);
		uint64_t cookie; socklen_t size = sizeof cookie;
		assert(getsockopt(authority[0], SOL_SOCKET, SO_COOKIE, &cookie, &size) == 0);
		pid_t pid = fork(); assert(pid >= 0);
		if (!pid) { close(ready[0]); close(authority[0]); close(authority[1]); service(ready[1], reject, cookie); }
		close(ready[1]); char byte; exact(ready[0], &byte, 1); close(ready[0]);
		struct libseat *seat = libseat_open_seat(&listener, &events);
		assert(getenv("SEAT_CONTEXTD_AUTHORITY_FD") && strcmp(getenv("SEAT_CONTEXTD_AUTHORITY_FD"), number) == 0);
		assert(fcntl(authority[0], F_GETFD) & FD_CLOEXEC);
		if (reject) assert(seat == NULL && events.enabled == 0);
		else {
			assert(seat && events.enabled == 0 && strcmp(libseat_seat_name(seat), "seat0") == 0);
			assert(fcntl(libseat_get_fd(seat), F_GETFD) & FD_CLOEXEC);
			assert(libseat_switch_session(seat, 2) == -1 && errno == EACCES);
			assert(libseat_dispatch(seat, 0) >= 0 && events.enabled == 0);
			/* Explicit fixture activation trigger, not fabricated by libseat. */
			response(libseat_get_fd(seat), CLIENT_PING);
			for (int i = 0; i < 10 && events.enabled == 0; i++) assert(libseat_dispatch(seat, 100) >= 0);
			assert(events.enabled > 0);
			assert(libseat_switch_session(seat, 2) == 0);
			assert(libseat_switch_session(seat, 64) == -1 && errno == EINVAL);
			int device; int id = libseat_open_device(seat, "/dev/null", &device); assert(id == 7); close(device);
			assert(libseat_close_device(seat, id) == 0);
			for (int i = 0; i < 10 && events.disabled == 0; i++) assert(libseat_dispatch(seat, 100) >= 0);
			assert(events.disabled == 1 && libseat_close_seat(seat) == 0);
		}
		close(authority[0]); close(authority[1]);
		int status; assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	return 0;
}
