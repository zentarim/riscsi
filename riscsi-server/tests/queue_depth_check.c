/*
 * Live queue depth check for one LUN URL (ADR-0009, ADR-0094).
 *
 * Queues many WRITE (10) at once and reads them back the same way, as fio does.
 * libiscsi holds what the command window has no room for, and sends the next
 * command the moment MaxCmdSN allows it. Automatic reconnect is off, because a
 * dropped Connection would otherwise be replayed for ever.
 */

#include <iscsi/iscsi.h>
#include <iscsi/scsi-lowlevel.h>

#include <poll.h>
#include <stdio.h>
#include <string.h>

enum { BLOCK_SIZE = 512, DEPTH = 32, NO_EVENTS_WAIT_MS = 100, POLL_WAIT_MS = 1000 };

struct progress {
    int finished;
    int failed;
};

struct read_back {
    struct progress *progress;
    const unsigned char *expected;
};

static unsigned char blocks[DEPTH][BLOCK_SIZE];

static void fail(struct iscsi_context *iscsi, const char *what) {
    fprintf(stderr, "%s: %s\n", what, iscsi_get_error(iscsi));
}

static void write_done(struct iscsi_context *iscsi, int status, void *command_data,
                       void *private_data) {
    struct progress *progress = private_data;
    struct scsi_task *task = command_data;

    (void)iscsi;
    if (status != SCSI_STATUS_GOOD) {
        progress->failed++;
    }
    progress->finished++;
    if (task != NULL) {
        scsi_free_scsi_task(task);
    }
}

static void read_done(struct iscsi_context *iscsi, int status, void *command_data,
                      void *private_data) {
    struct read_back *read = private_data;
    struct scsi_task *task = command_data;

    (void)iscsi;
    if (status != SCSI_STATUS_GOOD || task == NULL || task->datain.size != BLOCK_SIZE ||
        memcmp(task->datain.data, read->expected, BLOCK_SIZE) != 0) {
        read->progress->failed++;
    }
    read->progress->finished++;
    if (task != NULL) {
        scsi_free_scsi_task(task);
    }
}

static int wait_for_all(struct iscsi_context *iscsi, const struct progress *progress) {
    while (progress->finished < DEPTH) {
        struct pollfd socket;

        socket.fd = iscsi_get_fd(iscsi);
        socket.events = (short)iscsi_which_events(iscsi);
        socket.revents = 0;
        if (socket.events == 0) {
            poll(NULL, 0, NO_EVENTS_WAIT_MS);
            continue;
        }
        if (poll(&socket, 1, POLL_WAIT_MS) < 0) {
            perror("poll");
            return 1;
        }
        if (iscsi_service(iscsi, socket.revents) < 0) {
            fail(iscsi, "service");
            return 1;
        }
    }
    return progress->failed != 0;
}

static int write_all(struct iscsi_context *iscsi, int lun) {
    struct progress progress = {0, 0};
    int index;

    for (index = 0; index < DEPTH; index++) {
        memset(blocks[index], 0x40 + index, BLOCK_SIZE);
        if (iscsi_write10_task(iscsi, lun, (uint32_t)index, blocks[index], BLOCK_SIZE, BLOCK_SIZE,
                               0, 0, 0, 0, 0, write_done, &progress) == NULL) {
            fail(iscsi, "queue WRITE (10)");
            return 1;
        }
    }
    if (wait_for_all(iscsi, &progress) != 0) {
        fprintf(stderr, "%d of %d writes failed\n", progress.failed, DEPTH);
        return 1;
    }
    return 0;
}

static int read_all(struct iscsi_context *iscsi, int lun) {
    struct progress progress = {0, 0};
    struct read_back reads[DEPTH];
    int index;

    for (index = 0; index < DEPTH; index++) {
        reads[index].progress = &progress;
        reads[index].expected = blocks[index];
        if (iscsi_read10_task(iscsi, lun, (uint32_t)index, BLOCK_SIZE, BLOCK_SIZE, 0, 0, 0, 0, 0,
                              read_done, &reads[index]) == NULL) {
            fail(iscsi, "queue READ (10)");
            return 1;
        }
    }
    if (wait_for_all(iscsi, &progress) != 0) {
        fprintf(stderr, "%d of %d reads failed\n", progress.failed, DEPTH);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    struct iscsi_context *iscsi;
    struct iscsi_url *url;
    int status = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: queue-depth-check iscsi://host[:port]/target/lun\n");
        return 2;
    }

    iscsi = iscsi_create_context("iqn.2026-01.com.example:queue-depth-check");
    if (iscsi == NULL) {
        fprintf(stderr, "iscsi_create_context failed\n");
        return 1;
    }
    url = iscsi_parse_full_url(iscsi, argv[1]);
    if (url == NULL) {
        fail(iscsi, "URL");
        iscsi_destroy_context(iscsi);
        return 1;
    }
    if (iscsi_set_targetname(iscsi, url->target) != 0 ||
        iscsi_set_session_type(iscsi, ISCSI_SESSION_NORMAL) != 0) {
        fail(iscsi, "login setup");
        iscsi_destroy_url(url);
        iscsi_destroy_context(iscsi);
        return 1;
    }
    iscsi_set_noautoreconnect(iscsi, 1);
    if (iscsi_full_connect_sync(iscsi, url->portal, url->lun) != 0) {
        fail(iscsi, "login");
        iscsi_destroy_url(url);
        iscsi_destroy_context(iscsi);
        return 1;
    }

    if (write_all(iscsi, url->lun) == 0 && read_all(iscsi, url->lun) == 0) {
        status = 0;
    }
    iscsi_logout_sync(iscsi);
    iscsi_destroy_url(url);
    iscsi_destroy_context(iscsi);
    return status;
}
