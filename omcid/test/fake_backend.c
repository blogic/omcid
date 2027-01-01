// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <libomci-backend/backend.h>

#include "test/fake_backend.h"

struct fake_backend fake_backend;

/**
 * struct ob_timer - a timer that expires only when a test fires it
 * @cb: called when it fires
 * @priv: passed to @cb
 * @ms: the timeout of the last ob_timer_set()
 * @armed: whether the timer is set
 */
struct ob_timer {
	ob_timer_cb cb;
	void *priv;
	unsigned int ms;
	bool armed;
};

/**
 * struct ob_fd - a descriptor that only a test makes ready
 * @fd: the descriptor
 * @events: the events watched
 * @cb: called when a test reports events
 * @priv: passed to @cb
 */
struct ob_fd {
	int fd;
	unsigned int events;
	ob_fd_cb cb;
	void *priv;
};

static struct ob_msg fake_event;

/**
 * fake_backend_reset - empty the fake backend
 */
void fake_backend_reset(void)
{
	memset(&fake_backend, 0, sizeof(fake_backend));
}

/**
 * ob_log - count a log line and keep its text
 * @priority: the syslog priority
 * @fmt: the format
 * @...: its arguments
 *
 * The text of a line starts with its priority in angle brackets, as
 * syslog writes it: "<5>" for a notice.
 */
void ob_log(int priority, const char *fmt, ...)
{
	size_t used = strlen(fake_backend.log_text);
	size_t room = sizeof(fake_backend.log_text) - used;
	va_list ap;
	int head, len;

	if (priority >= 0 && priority < FAKE_LOG_PRIORITIES)
		fake_backend.logs[priority]++;
	head = snprintf(fake_backend.log_text + used, room, "<%d>", priority);
	if (head < 0 || (size_t)head >= room) {
		fake_backend.log_text[used] = '\0';
		return;
	}
	va_start(ap, fmt);
	len = vsnprintf(fake_backend.log_text + used + head, room - head, fmt,
			ap);
	va_end(ap);
	len += head;
	if (len < head || (size_t)len + 1 >= room) {
		fake_backend.log_text[used] = '\0';
		return;
	}
	fake_backend.log_text[used + len] = '\n';
	fake_backend.log_text[used + len + 1] = '\0';
}

/**
 * fake_log_has - whether a log line holds a text
 * @text: the text
 *
 * Return: true when a line of the log since the last reset holds @text.
 */
bool fake_log_has(const char *text)
{
	return strstr(fake_backend.log_text, text);
}

/**
 * ob_log_threshold - ignore the log threshold
 * @priority: the threshold, unused
 */
void ob_log_threshold(int priority)
{
}

/**
 * ob_trace_frame - trace nothing
 * @pdu: the frame, unused
 * @len: its length, unused
 * @tx: its direction, unused
 */
void ob_trace_frame(const uint8_t *pdu, size_t len, bool tx)
{
}

/**
 * ob_timer_new - create a timer that expires only when a test fires it
 * @cb: called by fake_timer_fire()
 * @priv: passed to @cb
 *
 * Return: the timer, or NULL when out of memory.
 */
struct ob_timer *ob_timer_new(ob_timer_cb cb, void *priv)
{
	struct ob_timer *timer = calloc(1, sizeof(*timer));

	if (!timer)
		return NULL;
	timer->cb = cb;
	timer->priv = priv;
	return timer;
}

/**
 * ob_timer_set - arm a timer
 * @timer: the timer
 * @ms: the timeout, kept for fake_timer_ms()
 */
void ob_timer_set(struct ob_timer *timer, unsigned int ms)
{
	timer->ms = ms;
	timer->armed = true;
}

/**
 * ob_timer_cancel - disarm a timer
 * @timer: the timer
 */
void ob_timer_cancel(struct ob_timer *timer)
{
	timer->armed = false;
}

/**
 * fake_timer_armed - whether a timer is set
 * @timer: the timer
 *
 * Return: true while the timer is set.
 */
bool fake_timer_armed(const struct ob_timer *timer)
{
	return timer->armed;
}

/**
 * fake_timer_ms - the timeout of a timer
 * @timer: the timer
 *
 * Return: the timeout of the last ob_timer_set().
 */
unsigned int fake_timer_ms(const struct ob_timer *timer)
{
	return timer->ms;
}

/**
 * fake_timer_fire - expire a timer as the loop would
 * @timer: the timer, disarmed before its callback runs
 */
void fake_timer_fire(struct ob_timer *timer)
{
	timer->armed = false;
	timer->cb(timer->priv);
}

/**
 * ob_timer_free - free a timer
 * @timer: the timer
 */
void ob_timer_free(struct ob_timer *timer)
{
	free(timer);
}

/**
 * ob_fd_add - watch a descriptor that only a test makes ready
 * @fd: the descriptor
 * @events: the events watched
 * @cb: called by fake_fd_fire()
 * @priv: passed to @cb
 *
 * Return: the handle, or NULL.
 */
struct ob_fd *ob_fd_add(int fd, unsigned int events, ob_fd_cb cb, void *priv)
{
	struct ob_fd *watch = calloc(1, sizeof(*watch));

	if (!watch)
		return NULL;
	watch->fd = fd;
	watch->events = events;
	watch->cb = cb;
	watch->priv = priv;
	return watch;
}

/**
 * ob_fd_events - record the events a descriptor is watched for
 * @watch: the handle
 * @events: the events
 *
 * Return: 0.
 */
int ob_fd_events(struct ob_fd *watch, unsigned int events)
{
	watch->events = events;
	return 0;
}

/**
 * fake_fd_events - the events a descriptor is watched for
 * @watch: the handle
 *
 * Return: the events of the last ob_fd_add() or ob_fd_events().
 */
unsigned int fake_fd_events(const struct ob_fd *watch)
{
	return watch->events;
}

/**
 * fake_fd_fire - report events on a descriptor as the loop would
 * @watch: the handle
 * @events: the events that occurred
 */
void fake_fd_fire(struct ob_fd *watch, unsigned int events)
{
	watch->cb(watch->priv, events);
}

/**
 * ob_fd_del - stop the watch of a descriptor
 * @watch: the handle
 */
void ob_fd_del(struct ob_fd *watch)
{
	free(watch);
}

/**
 * ob_network_publish - keep the network set nobody brings up
 * @net: the network set
 *
 * Return: 0.
 */
int ob_network_publish(const struct ob_network *net)
{
	fake_backend.network = *net;
	return 0;
}

/**
 * ob_network_retry - nothing to retry
 */
void ob_network_retry(void)
{
}

/**
 * ob_network_reconcile - nothing to reconcile
 */
void ob_network_reconcile(void)
{
}

/**
 * ob_iface_status - the interface state a test set
 * @name: the interface
 * @out: fake_backend.iface_status, or zeros on failure as the backend
 *	 answers
 *
 * Return: 0, or fake_backend.iface_status_err.
 */
int ob_iface_status(const char *name, struct ob_iface_status *out)
{
	*out = (struct ob_iface_status){ 0 };
	if (fake_backend.iface_status_err)
		return fake_backend.iface_status_err;
	*out = fake_backend.iface_status;
	return 0;
}

/**
 * ob_onu_disabled_get - the disabled state a test set
 * @disabled: the state
 *
 * Return: 0, or fake_backend.onu_disabled_err.
 */
int ob_onu_disabled_get(bool *disabled)
{
	fake_backend.onu_disabled_gets++;
	if (fake_backend.onu_disabled_err)
		return fake_backend.onu_disabled_err;
	*disabled = fake_backend.onu_disabled;
	return 0;
}

/**
 * ob_onu_disabled_set - keep the disabled state for a test to read
 * @disabled: the state
 *
 * Return: 0, or fake_backend.onu_disabled_err.
 */
int ob_onu_disabled_set(bool disabled)
{
	fake_backend.onu_disabled_sets++;
	if (fake_backend.onu_disabled_err)
		return fake_backend.onu_disabled_err;
	fake_backend.onu_disabled = disabled;
	return 0;
}

/**
 * ob_init - start nothing
 * @name: the daemon name
 * @flags: the log flags
 *
 * Return: 0.
 */
int ob_init(const char *name, unsigned int flags)
{
	return 0;
}

/**
 * ob_run - return at once, the tests drive the loop
 */
void ob_run(void)
{
}

/**
 * ob_stop - nothing to end
 */
void ob_stop(void)
{
}

/**
 * ob_done - nothing to release
 */
void ob_done(void)
{
}

/**
 * ob_object_add - keep the methods for fake_method_call()
 * @name: the object name
 * @methods: the methods
 * @n_methods: how many
 * @priv: passed to every method callback
 *
 * Return: 0.
 */
int ob_object_add(const char *name, const struct ob_method *methods,
		  unsigned int n_methods, void *priv)
{
	fake_backend.methods = methods;
	fake_backend.n_methods = n_methods;
	fake_backend.methods_priv = priv;
	return 0;
}

/**
 * fake_method_call - call a method as the bus would
 * @name: the method
 * @req: the arguments
 * @reply: the reply, cleared first
 *
 * Return: what the method returned, or -ENOENT for an unknown method.
 */
int fake_method_call(const char *name, const struct ob_req *req,
		     struct ob_msg *reply)
{
	unsigned int i;

	memset(reply, 0, sizeof(*reply));
	for (i = 0; i < fake_backend.n_methods; i++) {
		const struct ob_method *method = &fake_backend.methods[i];

		if (!strcmp(method->name, name))
			return method->cb(fake_backend.methods_priv, req,
					  reply);
	}
	return -ENOENT;
}

/**
 * ob_req_u32 - an argument of a request a test built
 * @req: the request
 * @name: the argument
 * @out: the value
 *
 * Return: 0, or -ENOENT when the test did not set it.
 */
int ob_req_u32(const struct ob_req *req, const char *name, uint32_t *out)
{
	unsigned int i;

	for (i = 0; req && i < req->n_args; i++) {
		if (strcmp(req->name[i], name))
			continue;
		*out = req->value[i];
		return 0;
	}
	return -ENOENT;
}

/**
 * field_add - append a field to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 *
 * Return: the field, or NULL when the message is full.
 */
static struct fake_field *field_add(struct ob_msg *msg, const char *name)
{
	struct fake_field *field;

	if (msg->n_fields >= FAKE_MSG_FIELDS)
		return NULL;
	field = &msg->field[msg->n_fields++];
	memset(field, 0, sizeof(*field));
	snprintf(field->name, sizeof(field->name), "%s", name ? name : "");
	return field;
}

/**
 * field_number - append a number to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 * @value: the value
 */
static void field_number(struct ob_msg *msg, const char *name, uint64_t value)
{
	struct fake_field *field = field_add(msg, name);

	if (field)
		field->value = value;
}

/**
 * ob_msg_u8 - record a small number
 * @msg: the message
 * @name: the field
 * @value: the value
 */
void ob_msg_u8(struct ob_msg *msg, const char *name, uint8_t value)
{
	field_number(msg, name, value);
}

/**
 * ob_msg_u32 - record a 32 bit number
 * @msg: the message
 * @name: the field
 * @value: the value
 */
void ob_msg_u32(struct ob_msg *msg, const char *name, uint32_t value)
{
	field_number(msg, name, value);
}

/**
 * ob_msg_u64 - record a 64 bit number
 * @msg: the message
 * @name: the field
 * @value: the value
 */
void ob_msg_u64(struct ob_msg *msg, const char *name, uint64_t value)
{
	field_number(msg, name, value);
}

/**
 * ob_msg_string - record a string
 * @msg: the message
 * @name: the field
 * @value: the value, cut at FAKE_FIELD_TEXT
 */
void ob_msg_string(struct ob_msg *msg, const char *name, const char *value)
{
	struct fake_field *field = field_add(msg, name);

	if (!field)
		return;
	snprintf(field->text, sizeof(field->text), "%s", value);
	field->is_text = true;
}

/**
 * ob_msg_table_open - flatten a table into the message
 * @msg: the message
 * @name: the field
 *
 * Return: a cookie nobody reads.
 */
void *ob_msg_table_open(struct ob_msg *msg, const char *name)
{
	return msg;
}

/**
 * ob_msg_table_close - end a table
 * @msg: the message
 * @cookie: unused
 */
void ob_msg_table_close(struct ob_msg *msg, void *cookie)
{
}

/**
 * ob_msg_array_open - flatten an array into the message
 * @msg: the message
 * @name: the field
 *
 * Return: a cookie nobody reads.
 */
void *ob_msg_array_open(struct ob_msg *msg, const char *name)
{
	return msg;
}

/**
 * ob_msg_array_close - end an array
 * @msg: the message
 * @cookie: unused
 */
void ob_msg_array_close(struct ob_msg *msg, void *cookie)
{
}

/**
 * fake_msg_find - the first field of a name
 * @msg: the message
 * @name: the field
 *
 * Return: the field, or NULL.
 */
const struct fake_field *fake_msg_find(const struct ob_msg *msg,
				       const char *name)
{
	unsigned int i;

	for (i = 0; i < msg->n_fields; i++) {
		if (!strcmp(msg->field[i].name, name))
			return &msg->field[i];
	}
	return NULL;
}

/**
 * ob_event_begin - start an event message
 *
 * Return: the message.
 */
struct ob_msg *ob_event_begin(void)
{
	memset(&fake_event, 0, sizeof(fake_event));
	return &fake_event;
}

/**
 * ob_event_send - count an event
 * @name: the event name
 * @msg: the message
 */
void ob_event_send(const char *name, struct ob_msg *msg)
{
	fake_backend.events++;
	snprintf(fake_backend.event_name, sizeof(fake_backend.event_name),
		 "%s", name);
}

/**
 * fake_config_set - add an option to the configuration a test serves
 * @type: the section type
 * @index: the section index within its type
 * @option: the option name
 * @value: the value, kept by reference
 */
void fake_config_set(const char *type, unsigned int index, const char *option,
		     const char *value)
{
	struct fake_option *entry;

	if (fake_backend.n_options >= FAKE_CONFIG_OPTIONS)
		return;
	entry = &fake_backend.options[fake_backend.n_options++];
	entry->type = type;
	entry->index = index;
	entry->option = option;
	entry->value = value;
}

/**
 * ob_config_load - load the configuration fake_config_set() built
 * @package: unused
 *
 * Return: 0, or the error a test set.
 */
int ob_config_load(const char *package)
{
	return fake_backend.config_err;
}

/**
 * ob_config_count - the sections of a type
 * @type: the section type
 *
 * Return: one more than the highest index of @type.
 */
unsigned int ob_config_count(const char *type)
{
	unsigned int i, n = 0;

	for (i = 0; i < fake_backend.n_options; i++) {
		const struct fake_option *entry = &fake_backend.options[i];

		if (!strcmp(entry->type, type) && entry->index >= n)
			n = entry->index + 1;
	}
	return n;
}

/**
 * ob_config_get - an option of a section
 * @type: the section type
 * @index: the section index within its type
 * @option: the option name
 *
 * Return: the value, or NULL.
 */
const char *ob_config_get(const char *type, unsigned int index,
			  const char *option)
{
	unsigned int i;

	for (i = 0; i < fake_backend.n_options; i++) {
		const struct fake_option *entry = &fake_backend.options[i];

		if (!strcmp(entry->type, type) && entry->index == index &&
		    !strcmp(entry->option, option))
			return entry->value;
	}
	return NULL;
}

/**
 * ob_config_free - nothing to free
 */
void ob_config_free(void)
{
}

/**
 * ob_image_begin - accept an image
 * @slot: the slot
 * @size: the size
 *
 * Return: 0.
 */
int ob_image_begin(unsigned int slot, uint32_t size)
{
	return 0;
}

/**
 * ob_image_write - accept a part of an image
 * @slot: the slot
 * @offset: where it starts
 * @data: the part
 * @len: its length
 *
 * Return: 0.
 */
int ob_image_write(unsigned int slot, uint32_t offset, const uint8_t *data,
		   size_t len)
{
	return 0;
}

/**
 * ob_image_verify - report every image good at once, with no version
 * @slot: the slot
 * @done: called with the verdict
 * @priv: passed to @done
 *
 * Return: 0.
 */
int ob_image_verify(unsigned int slot, ob_image_cb done, void *priv)
{
	done(priv, slot, true, NULL);
	return 0;
}

/**
 * ob_image_discard - count a discard
 * @slot: the slot
 */
void ob_image_discard(unsigned int slot)
{
	fake_backend.image_discards++;
	fake_backend.image_discarded |= 1u << slot;
}

/**
 * ob_reboot - count a reboot and return, as a reboot that failed does
 */
void ob_reboot(void)
{
	fake_backend.reboots++;
}

/**
 * ob_reboot_request - record a reboot request
 * @depth: the reboot depth
 * @image: the reboot image
 *
 * Return: 0.
 */
int ob_reboot_request(unsigned int depth, unsigned int image)
{
	fake_backend.reboot_requests++;
	fake_backend.reboot_depth = depth;
	fake_backend.reboot_image = image;
	return 0;
}
