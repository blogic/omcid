// SPDX-License-Identifier: LGPL-2.1-only
/* Copyright (C) 2026 John Crispin <john@phrozen.org> */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "internal.h"

#define OB_OBJECTS_MAX	4

/**
 * struct ob_req - a call of a method
 * @tb: the arguments as the caller sent them, in the order of the
 *	names of the method
 * @method: the method
 */
struct ob_req {
	struct blob_attr *tb[OB_METHOD_ARGS_MAX];
	const struct ob_method *method;
};

/**
 * struct ob_object - an object published on the bus
 * @obj: the ubus object
 * @type: its type
 * @ubus_methods: its ubus methods, one per entry of @methods
 * @policies: the argument policies of all the ubus methods
 * @methods: the methods of the caller
 * @n_methods: the number of entries in @methods
 * @priv: passed to every method callback
 */
struct ob_object {
	struct ubus_object obj;
	struct ubus_object_type type;
	struct ubus_method *ubus_methods;
	struct blobmsg_policy *policies;
	const struct ob_method *methods;
	unsigned int n_methods;
	void *priv;
};

static struct ubus_auto_conn conn;
static struct ob_object objects[OB_OBJECTS_MAX];
static unsigned int n_objects;
static struct ob_msg reply;
static struct ob_msg event;

/**
 * args_count - the number of arguments of a method
 * @method: the method
 *
 * Return: the number of names before the first NULL, at most
 * OB_METHOD_ARGS_MAX.
 */
static unsigned int args_count(const struct ob_method *method)
{
	unsigned int n = 0;

	while (n < OB_METHOD_ARGS_MAX && method->args[n])
		n++;
	return n;
}

/**
 * status_of - the ubus status of an errno
 * @err: 0, or a negative errno
 *
 * Return: the UBUS_STATUS_ code.
 */
static int status_of(int err)
{
	if (!err)
		return UBUS_STATUS_OK;
	if (err == -EINVAL)
		return UBUS_STATUS_INVALID_ARGUMENT;
	if (err == -ENOENT)
		return UBUS_STATUS_NOT_FOUND;
	return UBUS_STATUS_UNKNOWN_ERROR;
}

/**
 * method_cb - hand a call of the bus to the callback of its method
 * @ctx: the bus
 * @obj: the object called
 * @req: the request, for the reply
 * @method: the name of the method
 * @msg: the arguments
 *
 * Return: the ubus status of the call.
 */
static int method_cb(struct ubus_context *ctx, struct ubus_object *obj,
		     struct ubus_request_data *req, const char *method,
		     struct blob_attr *msg)
{
	struct ob_object *object = container_of(obj, struct ob_object, obj);
	struct ob_req request = { 0 };
	unsigned int i;
	int err;

	for (i = 0; i < object->n_methods; i++) {
		if (!strcmp(object->methods[i].name, method))
			break;
	}
	if (i == object->n_methods)
		return UBUS_STATUS_METHOD_NOT_FOUND;

	request.method = &object->methods[i];
	if (object->ubus_methods[i].n_policy)
		blobmsg_parse(object->ubus_methods[i].policy,
			      object->ubus_methods[i].n_policy, request.tb,
			      blob_data(msg), blob_len(msg));
	blob_buf_init(&reply.buf, 0);
	err = request.method->cb(object->priv, &request, &reply);
	if (err)
		return status_of(err);
	if (blob_len(reply.buf.head))
		ubus_send_reply(ctx, req, reply.buf.head);
	return UBUS_STATUS_OK;
}

/**
 * object_publish - add an object to the bus
 * @object: the object
 *
 * A failure is logged.
 */
static void object_publish(struct ob_object *object)
{
	int err = ubus_add_object(&conn.ctx, &object->obj);

	if (err)
		ob_log(LOG_ERR, "ubus: cannot add the %s object: %s",
		       object->obj.name, ubus_strerror(err));
}

/**
 * connected - publish every object once the bus connects
 * @ctx: the bus
 *
 * This runs after the first connection and after every reconnect.
 */
static void connected(struct ubus_context *ctx)
{
	unsigned int i;

	for (i = 0; i < n_objects; i++)
		object_publish(&objects[i]);
	ob_trace_ubus(ctx);
}

/**
 * ob_rpc_start - connect to the bus and keep the connection
 */
void ob_rpc_start(void)
{
	conn.cb = connected;
	ubus_auto_connect(&conn);
}

/**
 * ob_rpc_stop - leave the bus and free the objects and the messages
 */
void ob_rpc_stop(void)
{
	unsigned int i;

	ubus_auto_shutdown(&conn);
	for (i = 0; i < n_objects; i++) {
		free(objects[i].ubus_methods);
		free(objects[i].policies);
	}
	n_objects = 0;
	blob_buf_free(&reply.buf);
	blob_buf_free(&event.buf);
}

/**
 * ob_rpc_invoke - call a method of another object on the bus
 * @object: the path of the object
 * @method: the method
 * @msg: the arguments
 * @cb: called with the reply data, or NULL
 * @priv: stored in the request for @cb
 *
 * The call waits up to OB_UBUS_TIMEOUT_MS for the answer.
 *
 * Return: 0, or a UBUS_STATUS_ code; UBUS_STATUS_CONNECTION_FAILED
 * without a connection to the bus.
 */
int ob_rpc_invoke(const char *object, const char *method, struct blob_attr *msg,
		  ubus_data_handler_t cb, void *priv)
{
	struct ubus_context *ctx = &conn.ctx;
	uint32_t id;
	int err;

	if (!ctx->sock.registered)
		return UBUS_STATUS_CONNECTION_FAILED;
	err = ubus_lookup_id(ctx, object, &id);
	if (err)
		return err;
	return ubus_invoke(ctx, id, method, msg, cb, priv, OB_UBUS_TIMEOUT_MS);
}

/**
 * object_build - the ubus methods and policies of an object
 * @object: the object
 *
 * Every argument takes any type; ob_req_u32() checks the value.
 *
 * Return: 0, or -ENOMEM.
 */
static int object_build(struct ob_object *object)
{
	unsigned int i, j, n_args = 0;
	struct blobmsg_policy *policy;

	for (i = 0; i < object->n_methods; i++)
		n_args += args_count(&object->methods[i]);
	object->ubus_methods = calloc(object->n_methods,
				      sizeof(*object->ubus_methods));
	object->policies = calloc(n_args ? n_args : 1,
				  sizeof(*object->policies));
	if (!object->ubus_methods || !object->policies)
		return -ENOMEM;

	policy = object->policies;
	for (i = 0; i < object->n_methods; i++) {
		struct ubus_method *um = &object->ubus_methods[i];

		um->name = object->methods[i].name;
		um->handler = method_cb;
		um->n_policy = args_count(&object->methods[i]);
		um->policy = um->n_policy ? policy : NULL;
		for (j = 0; j < (unsigned int)um->n_policy; j++, policy++) {
			policy->name = object->methods[i].args[j];
			policy->type = BLOBMSG_TYPE_UNSPEC;
		}
	}
	object->type.name = object->obj.name;
	object->type.methods = object->ubus_methods;
	object->type.n_methods = object->n_methods;
	object->obj.type = &object->type;
	object->obj.methods = object->ubus_methods;
	object->obj.n_methods = object->n_methods;
	return 0;
}

/**
 * ob_object_add - publish an object with its methods on the bus
 * @name: the object name
 * @methods: the methods; the table must stay valid. A method takes
 *	     unsigned integer arguments only, named in @args, NULL after
 *	     the last.
 * @n_methods: how many
 * @priv: passed to every method callback
 *
 * The object is published again after every reconnect. A callback
 * returns 0 or a negative errno. What it put into the reply is sent; a
 * callback that put nothing sends no reply data.
 *
 * Return: 0, or a negative errno.
 */
int ob_object_add(const char *name, const struct ob_method *methods,
		  unsigned int n_methods, void *priv)
{
	struct ob_object *object;
	int err;

	if (n_objects >= OB_OBJECTS_MAX)
		return -ENOSPC;
	object = &objects[n_objects];
	memset(object, 0, sizeof(*object));
	object->obj.name = name;
	object->methods = methods;
	object->n_methods = n_methods;
	object->priv = priv;
	err = object_build(object);
	if (err) {
		free(object->ubus_methods);
		free(object->policies);
		return err;
	}
	n_objects++;
	if (conn.ctx.sock.registered)
		object_publish(object);
	return 0;
}

/**
 * ob_req_u32 - read one argument of a request
 * @req: the request
 * @name: the argument, as the method's @args names it
 * @out: the value
 *
 * Return: 0, -ENOENT when the caller did not send it, or -EINVAL when it
 * is not an unsigned 32 bit number.
 */
int ob_req_u32(const struct ob_req *req, const char *name, uint32_t *out)
{
	unsigned int i;

	for (i = 0; i < OB_METHOD_ARGS_MAX && req->method->args[i]; i++) {
		if (strcmp(req->method->args[i], name))
			continue;
		if (!req->tb[i])
			return -ENOENT;
		return ob_arg_u32(req->tb[i], out);
	}
	return -ENOENT;
}

/**
 * ob_msg_u8 - add a boolean or a small number to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 * @value: the value
 */
void ob_msg_u8(struct ob_msg *msg, const char *name, uint8_t value)
{
	blobmsg_add_u8(&msg->buf, name, value);
}

/**
 * ob_msg_u32 - add a 32 bit number to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 * @value: the value
 */
void ob_msg_u32(struct ob_msg *msg, const char *name, uint32_t value)
{
	blobmsg_add_u32(&msg->buf, name, value);
}

/**
 * ob_msg_u64 - add a 64 bit number to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 * @value: the value
 */
void ob_msg_u64(struct ob_msg *msg, const char *name, uint64_t value)
{
	blobmsg_add_u64(&msg->buf, name, value);
}

/**
 * ob_msg_string - add a string to a message
 * @msg: the message
 * @name: the field, or NULL inside an array
 * @value: the value
 */
void ob_msg_string(struct ob_msg *msg, const char *name, const char *value)
{
	blobmsg_add_string(&msg->buf, name, value);
}

/**
 * ob_msg_table_open - start a table of named fields
 * @msg: the message
 * @name: the field, or NULL inside an array
 *
 * Return: the cookie for ob_msg_table_close().
 */
void *ob_msg_table_open(struct ob_msg *msg, const char *name)
{
	return blobmsg_open_table(&msg->buf, name);
}

/**
 * ob_msg_table_close - end a table
 * @msg: the message
 * @cookie: what ob_msg_table_open() returned
 */
void ob_msg_table_close(struct ob_msg *msg, void *cookie)
{
	blobmsg_close_table(&msg->buf, cookie);
}

/**
 * ob_msg_array_open - start an array of unnamed values
 * @msg: the message
 * @name: the field, or NULL inside an array
 *
 * Return: the cookie for ob_msg_array_close().
 */
void *ob_msg_array_open(struct ob_msg *msg, const char *name)
{
	return blobmsg_open_array(&msg->buf, name);
}

/**
 * ob_msg_array_close - end an array
 * @msg: the message
 * @cookie: what ob_msg_array_open() returned
 */
void ob_msg_array_close(struct ob_msg *msg, void *cookie)
{
	blobmsg_close_array(&msg->buf, cookie);
}

/**
 * ob_event_begin - start the message of an event
 *
 * One event is built at a time: a second call before ob_event_send()
 * starts the message again.
 *
 * Return: the message to fill and hand to ob_event_send().
 */
struct ob_msg *ob_event_begin(void)
{
	blob_buf_init(&event.buf, 0);
	return &event;
}

/**
 * ob_event_send - broadcast an event on the bus
 * @name: the event name
 * @msg: the message ob_event_begin() returned
 *
 * Without a connection to the bus the event is dropped.
 */
void ob_event_send(const char *name, struct ob_msg *msg)
{
	if (!conn.ctx.sock.registered)
		return;
	ubus_send_event(&conn.ctx, name, msg->buf.head);
}
