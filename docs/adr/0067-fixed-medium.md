# Data LUNs have a fixed medium unless created removable, and a prevention holds off lun destroy and lun remove_medium

ADR-0100 holds the fixed and the removable medium of a data LUN, and the prevention that holds off `lun destroy`, `lun remove_medium` and an eject.
