/* Live WRITE (6) / READ (6) check for one LUN URL (ADR-0009). */

#include <iscsi/iscsi.h>
#include <iscsi/scsi-lowlevel.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int BLOCK_SIZE = 512;
static const uint32_t WHOLE_LUN_BLOCKS = 256;

static void fail(struct iscsi_context *iscsi, const char *what) {
    fprintf(stderr, "%s: %s\n", what, iscsi_get_error(iscsi));
}

static int write6_then_read(struct iscsi_context *iscsi, int lun, uint32_t blocks,
                            unsigned char pattern) {
    uint32_t bytes = blocks * (uint32_t)BLOCK_SIZE;
    unsigned char cdb[6] = {0x0A, 0, 0, 0, 0, 0};
    struct scsi_task *task;
    struct scsi_task *done;
    struct scsi_task *read_task;
    struct iscsi_data data;
    unsigned char *payload;
    int mismatch;

    if (blocks < WHOLE_LUN_BLOCKS) {
        cdb[4] = (unsigned char)blocks;
    }

    task = scsi_create_task(6, cdb, SCSI_XFER_WRITE, (int)bytes);
    if (task == NULL) {
        fprintf(stderr, "WRITE (6) task allocation failed\n");
        return 1;
    }
    payload = malloc(bytes);
    if (payload == NULL) {
        scsi_free_scsi_task(task);
        fprintf(stderr, "WRITE (6) payload allocation failed\n");
        return 1;
    }
    memset(payload, pattern, bytes);
    data.size = bytes;
    data.data = payload;

    done = iscsi_scsi_command_sync(iscsi, lun, task, &data);
    if (done == NULL) {
        scsi_free_scsi_task(task);
        free(payload);
        fail(iscsi, "WRITE (6)");
        return 1;
    }
    if (done->status != SCSI_STATUS_GOOD) {
        fprintf(stderr, "WRITE (6) status %d: %s\n", done->status, iscsi_get_error(iscsi));
        scsi_free_scsi_task(done);
        free(payload);
        return 1;
    }
    scsi_free_scsi_task(done);

    read_task = iscsi_read6_sync(iscsi, lun, 0, bytes, BLOCK_SIZE);
    if (read_task == NULL) {
        free(payload);
        fail(iscsi, "READ (6)");
        return 1;
    }
    if (read_task->status != SCSI_STATUS_GOOD) {
        fprintf(stderr, "READ (6) status %d: %s\n", read_task->status, iscsi_get_error(iscsi));
        scsi_free_scsi_task(read_task);
        free(payload);
        return 1;
    }
    mismatch = read_task->datain.size != (int)bytes || read_task->datain.data == NULL ||
               memcmp(read_task->datain.data, payload, bytes) != 0;
    scsi_free_scsi_task(read_task);
    free(payload);
    if (mismatch) {
        fprintf(stderr, "READ (6) payload mismatch for %u blocks\n", blocks);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    struct iscsi_context *iscsi;
    struct iscsi_url *url;
    int status = 1;

    if (argc != 2) {
        fprintf(stderr, "usage: write6-check iscsi://host[:port]/target/lun\n");
        return 2;
    }

    iscsi = iscsi_create_context("iqn.2026-01.com.example:write6-check");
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
        iscsi_set_session_type(iscsi, ISCSI_SESSION_NORMAL) != 0 ||
        iscsi_set_immediate_data(iscsi, ISCSI_IMMEDIATE_DATA_NO) != 0 ||
        iscsi_set_initial_r2t(iscsi, ISCSI_INITIAL_R2T_YES) != 0) {
        fail(iscsi, "login setup");
        iscsi_destroy_url(url);
        iscsi_destroy_context(iscsi);
        return 1;
    }
    if (iscsi_full_connect_sync(iscsi, url->portal, url->lun) != 0) {
        fail(iscsi, "login");
        iscsi_destroy_url(url);
        iscsi_destroy_context(iscsi);
        return 1;
    }

    if (write6_then_read(iscsi, url->lun, 1, 0xA5) == 0 &&
        write6_then_read(iscsi, url->lun, WHOLE_LUN_BLOCKS, 0x5A) == 0) {
        status = 0;
    }
    iscsi_logout_sync(iscsi);
    iscsi_destroy_url(url);
    iscsi_destroy_context(iscsi);
    return status;
}
