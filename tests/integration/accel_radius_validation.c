/* In-memory fixtures for the actual functions extracted from the pinned patch. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <openssl/md5.h>
#include "attr_defs.h"

#define AP_STATE_ACTIVE 2
#define CODE_COA_REQUEST 43
#define CODE_DISCONNECT_REQUEST 40
struct attr_type { int id; };
struct rad_attr_t {
    struct attr_type *attr;
    void *vendor;
    int len;
    union { int integer; char *string; uint8_t *octets; in_addr_t ipaddr; } val;
};
struct attrs { struct rad_attr_t *rows; size_t count; };
struct rad_packet_t { uint8_t *buf, *secret; int code; unsigned int len; struct attrs attrs; };
struct rad_req_t { struct rad_packet_t *pack; };
struct session { int state; void *ipv4; };
struct radius_pd_t { struct session *ses; uint8_t *attr_class; unsigned int attr_class_len; };
#define list_for_each_entry(row, head, ignored) \
    for (size_t idx = 0; idx < (head)->count && ((row) = &(head)->rows[idx], 1); idx++)
#define INT(code, val_) { .attr = &(struct attr_type){code}, .len = 4, .val.integer = (val_) }
#define STR(code, val_) { .attr = &(struct attr_type){code}, .len = sizeof(val_) - 1, .val.string = (val_) }
#define OCT(code, val_) { .attr = &(struct attr_type){code}, .len = 16, .val.octets = (val_) }

/* PATCHED VALIDATORS */

static unsigned int length(struct attrs attrs)
{
    unsigned int n = 20;
    for (size_t i = 0; i < attrs.count; ++i)
        n += attrs.rows[i].len + 2;
    return n;
}

static void reply_policy(void)
{
    uint8_t value[16] = {0};
    struct rad_attr_t values[] = {
        INT(Service_Type, Service_Type_Framed_User), INT(Framed_Protocol, Framed_Protocol_PPP),
        STR(Framed_Pool, "subscribers"), INT(Acct_Interim_Interval, 60),
        OCT(Class, value), STR(Filter_Id, "25000/5000"), OCT(Message_Authenticator, value),
        STR(Filter_Id, "100000/20000"), INT(Framed_IP_Address, 1),
    };
    struct rad_packet_t packet = {.attrs = {values, 7}};
    packet.len = length(packet.attrs);
    assert(lab_reply_valid(&packet));
    values[1].len = 3;
    assert(!lab_reply_valid(&packet));
    values[1].len = 4;
    values[5].val.string = "05000/25000";
    values[5].len = strlen(values[5].val.string);
    assert(!lab_reply_valid(&packet));
    values[5].val.string = "25000/5000";
    values[5].len = strlen(values[5].val.string);
    packet.attrs.count = 8;
    packet.len = length(packet.attrs);
    assert(!lab_reply_valid(&packet));
    packet.attrs.count = 9;
    assert(!lab_reply_valid(&packet));
    packet.attrs.count = 7;
    packet.len = length(packet.attrs) + 3; /* Unrecognized wire attribute. */
    assert(!lab_reply_valid(&packet));
}

static void reply_signatures(void)
{
    uint8_t key[] = "disposable test material";
    uint8_t request[20] = {1, 43, 0, 20};
    uint8_t reply[56] = {2, 43, 0, 38, [20] = Message_Authenticator, [21] = 18};
    unsigned int n;
    uint8_t digest[EVP_MAX_MD_SIZE];
    struct rad_packet_t sent = {.buf = request, .secret = key};
    struct rad_packet_t received = {.buf = reply, .len = 38};
    struct rad_req_t req = {.pack = &sent};
    MD5_CTX ctx;

    memset(request + 4, 7, 16);
    memcpy(reply + 4, request + 4, 16);
    assert(HMAC(EVP_md5(), key, sizeof(key)-1, reply, 38, digest, &n));
    memcpy(reply + 22, digest, 16);
    MD5_Init(&ctx);
    MD5_Update(&ctx, reply, 38);
    MD5_Update(&ctx, key, sizeof(key)-1);
    MD5_Final(reply + 4, &ctx);
    assert(!verify_access_message_authenticator(&req, &received));
    assert(!verify_response_authenticator(&req, &received));
    reply[4] ^= 1;
    assert(verify_response_authenticator(&req, &received));
    reply[20] = Reply_Message; /* Missing Message-Authenticator. */
    assert(verify_access_message_authenticator(&req, &received));
    reply[20] = Message_Authenticator;
    reply[21] = 1;
    assert(verify_access_message_authenticator(&req, &received));
    reply[21] = 18;
    reply[38] = Message_Authenticator;
    reply[39] = 18;
    received.len = sizeof(reply);
    assert(verify_access_message_authenticator(&req, &received));
}

static void dynamic_requests(void)
{
    uint8_t value[16] = {1}, old[16] = {2}, header[20] = {43, 5, 0, 20};
    struct rad_attr_t values[] = {
        STR(NAS_Identifier, "isp-bng-01"), INT(NAS_IP_Address, 1), STR(User_Name, "SUB-001"),
        STR(Acct_Session_Id, "a123"), INT(Framed_IP_Address, 2), OCT(Class, value),
        INT(Event_Timestamp, time(NULL)), STR(Filter_Id, "25000/5000"), STR(User_Name, "SUB-002"),
    };
    struct rad_packet_t packet = {.buf = header, .code = CODE_COA_REQUEST, .attrs = {values, 8}};
    struct rad_attr_t *class = NULL;
    struct session active = {.state = AP_STATE_ACTIVE, .ipv4 = &packet};
    struct radius_pd_t session = {.ses = &active, .attr_class = value, .attr_class_len = 16};
    packet.len = length(packet.attrs);
    assert(lab_dae_valid(&packet, &class));
    assert(lab_dae_targets_session(&session, class));
    session.attr_class = old;
    assert(!lab_dae_targets_session(&session, class));
    assert(!lab_dae_seen(&packet));
    assert(lab_dae_seen(&packet));
    packet.attrs.count = 9;
    packet.len = length(packet.attrs);
    assert(!lab_dae_valid(&packet, &class));
    packet.attrs.count = 8;
    packet.len = length(packet.attrs);
    values[6].val.integer += 90;
    assert(!lab_dae_valid(&packet, &class));
    values[6].val.integer -= 180;
    assert(!lab_dae_valid(&packet, &class));
    values[6].val.integer += 90;
    packet.code = CODE_DISCONNECT_REQUEST;
    assert(!lab_dae_valid(&packet, &class));
    packet.attrs.count = 7;
    packet.len = length(packet.attrs);
    assert(lab_dae_valid(&packet, &class));
    packet.attrs.count = 6;
    packet.len = length(packet.attrs);
    assert(!lab_dae_valid(&packet, &class));
}

int main(void)
{
    reply_policy();
    reply_signatures();
    dynamic_requests();
    puts("Pinned Accel-PPP reply and Dynamic Authorization validators passed");
    return 0;
}
