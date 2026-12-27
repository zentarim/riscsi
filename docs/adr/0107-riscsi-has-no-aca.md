# riscsi has no ACA and refuses NACA and LINK

riscsi supports neither ACA nor linked commands. Standard INQUIRY reports NORMACA=0. SAM-3 5.2 then requires CHECK CONDITION, ILLEGAL REQUEST, INVALID FIELD IN CDB for a CDB with NACA=1, and CHECK CONDITION with ILLEGAL REQUEST for one with LINK=1. Both get INVALID FIELD IN CDB, as in tgt, whose `scsi_cmd_perform` tests the two bits together. `parse_cdb` checks them once, in the CONTROL byte that the GROUP CODE places (SPC-3 4.3.4), after the opcode is known. So an unsupported opcode is still INVALID COMMAND OPERATION CODE, and the refusal keeps the place of every other invalid field: after the Task attribute, a Unit Attention and a Deferred error (ADR-0092).

The vendor-specific bits 7 and 6, the reserved bits 5 to 3 and the obsolete bit 1 are ignored, as in tgt. QEMU's scsi-disk reads no bit of the CONTROL byte. Refusing them would turn away CDBs that both run, for a rule no initiator relies on. TEST UNIT READY alone keeps its older check that every bit of byte 5 is zero.

With no ACA there is nothing for CLEAR ACA to clear, and SAM-3 7.4 requires it only of a logical unit that supports ACA, so it gets Task Management Function response 5, function not supported. A command with the ACA Task attribute is refused as ADR-0092 says.
