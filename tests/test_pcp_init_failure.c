/* Exercise only failed socket creation so a leak checker can attribute each
 * lost context to its initializer. No real socket or gateway is needed. */
#ifdef HAVE_CONFIG_H
#include "config.h"
#else
#include "default_config.h"
#endif

#include "pcp_socket.h"
#include "test_macro.h"
#include <stdio.h>
#include <stdlib.h>

static unsigned int creates, closes;

static PCP_SOCKET fail_create(int domain, int type, int protocol) {
    (void)domain;
    (void)type;
    (void)protocol;
    ++creates;
    return PCP_INVALID_SOCKET;
}

static int record_close(PCP_SOCKET sock) {
    (void)sock;
    ++closes;
    return 0;
}

int main(void) {
    pcp_socket_vt_t sockets = {fail_create, NULL, NULL, record_close};
    struct sockaddr_in source = {0};
    unsigned int i;

    pcp_log_level = PCP_LOGLVL_NONE;
    source.sin_family = AF_INET;
    for (i = 0; i < 16; ++i) {
        TEST(pcp_init(DISABLE_AUTODISCOVERY, &sockets) == NULL);
        TEST(pcp_init_for_source(DISABLE_AUTODISCOVERY, &sockets,
                                 (struct sockaddr *)&source) == NULL);
    }
    TEST(creates == 2 * i);
    TEST(closes == 0);
    return 0;
}
