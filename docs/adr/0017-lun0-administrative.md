# LUN 0 is mandatory and administrative

Every Target always has LUN 0. It is an administrative logical unit: a Block Device cannot be bound to it, and data LUNs use other numbers. LUN 0 is created with the Target, not through `lun add`.

LUN 0 presents SCSI peripheral device type storage array controller (`0x0C`) on every Target. Its command set stays administrative: it answers INQUIRY, TEST UNIT READY, REPORT LUNS, REQUEST SENSE and REPORT SUPPORTED OPERATION CODES (ADR-0120), and any other command gets CHECK CONDITION, invalid command operation code.
