/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#ifndef OMCID_TEST_FAKE_BACKEND_H
#define OMCID_TEST_FAKE_BACKEND_H

#include <stdbool.h>
#include <stdint.h>

#include <syslog.h>

#include <libomci-backend/backend.h>

#define FAKE_LOG_PRIORITIES	(LOG_DEBUG + 1)
#define FAKE_MSG_FIELDS		512
#define FAKE_FIELD_NAME		32
#define FAKE_FIELD_TEXT		128
#define FAKE_REQ_ARGS		4
#define FAKE_CONFIG_OPTIONS	32
#define FAKE_LOG_TEXT		8192

/**
 * struct fake_field - one field of a message the fake bus records
 * @name: the field name, empty inside an array
 * @text: the value of a string field
 * @value: the value of a number field
 * @is_text: whether the field is a string
 */
struct fake_field {
	char name[FAKE_FIELD_NAME];
	char text[FAKE_FIELD_TEXT];
	uint64_t value;
	bool is_text;
};

/**
 * struct ob_msg - a message of the fake bus, its tables and arrays flattened
 * @n_fields: the number of entries in @field
 * @field: the fields in the order they were added
 */
struct ob_msg {
	unsigned int n_fields;
	struct fake_field field[FAKE_MSG_FIELDS];
};

/**
 * struct ob_req - the arguments of a method call that a test builds
 * @name: the argument names
 * @value: the argument values
 * @n_args: the number of entries in @name and @value
 */
struct ob_req {
	const char *name[FAKE_REQ_ARGS];
	uint32_t value[FAKE_REQ_ARGS];
	unsigned int n_args;
};

/**
 * struct fake_option - one option of the configuration a test serves
 * @type: the section type
 * @index: the section index within its type
 * @option: the option name
 * @value: the value
 */
struct fake_option {
	const char *type;
	unsigned int index;
	const char *option;
	const char *value;
};

struct ob_method;

/**
 * struct fake_backend - a backend for the host tests
 * @onu_disabled: the disabled state of the ONU
 * @onu_disabled_err: the error of a read or write of that state, 0 for none
 * @onu_disabled_gets: how many times the state was read
 * @onu_disabled_sets: how many times the state was written
 * @logs: the number of log lines of each priority
 * @log_text: the log lines, one per line, as far as they fit
 * @config_err: the error of ob_config_load(), 0 for none
 * @n_options: the number of entries in @options
 * @options: the configuration
 * @methods: the methods of the bus object
 * @n_methods: the number of entries in @methods
 * @methods_priv: passed to every method
 * @events: how many events were sent
 * @event_name: the name of the last event
 * @reboots: how many times a reboot was asked for
 * @reboot_requests: how many times the reboot helper was started
 * @reboot_depth: the depth of the last reboot request
 * @reboot_image: the image of the last reboot request
 * @network: the network set of the last publication
 * @image_discards: how many images were discarded
 * @image_discarded: the slots discarded, one bit per slot
 * @iface_status_err: the error of ob_iface_status(), 0 for none
 * @iface_status: the interface state ob_iface_status() reports
 *
 * The fake has timers that expire only when a test fires them; a log that
 * counts its lines; descriptors that only a test makes ready; a network
 * nobody brings up; a disabled state that a test sets and reads; a bus whose
 * methods a test calls; a configuration a test writes; a reboot that
 * returns.
 */
struct fake_backend {
	bool onu_disabled;
	int onu_disabled_err;
	unsigned int onu_disabled_gets;
	unsigned int onu_disabled_sets;
	unsigned int logs[FAKE_LOG_PRIORITIES];
	char log_text[FAKE_LOG_TEXT];
	int config_err;
	unsigned int n_options;
	struct fake_option options[FAKE_CONFIG_OPTIONS];
	const struct ob_method *methods;
	unsigned int n_methods;
	void *methods_priv;
	unsigned int events;
	char event_name[FAKE_FIELD_NAME];
	unsigned int reboots;
	unsigned int reboot_requests;
	unsigned int reboot_depth;
	unsigned int reboot_image;
	struct ob_network network;
	unsigned int image_discards;
	unsigned int image_discarded;
	int iface_status_err;
	struct ob_iface_status iface_status;
};

extern struct fake_backend fake_backend;

struct ob_timer;
struct ob_fd;

void fake_backend_reset(void);
bool fake_log_has(const char *text);
bool fake_timer_armed(const struct ob_timer *timer);
unsigned int fake_timer_ms(const struct ob_timer *timer);
void fake_timer_fire(struct ob_timer *timer);
unsigned int fake_fd_events(const struct ob_fd *watch);
void fake_fd_fire(struct ob_fd *watch, unsigned int events);
void fake_config_set(const char *type, unsigned int index, const char *option,
		     const char *value);
int fake_method_call(const char *name, const struct ob_req *req,
		     struct ob_msg *reply);
const struct fake_field *fake_msg_find(const struct ob_msg *msg,
				       const char *name);

#endif
