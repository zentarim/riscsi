# QCOW2 Block Device is one image file

A QCOW2 Block Device is identified by a single image path. Differencing disks use the backing chain recorded inside the QCOW2 image; `riscsi-qcow2` follows that chain when opening the Block Device. The control plane does not configure an explicit multi-file chain or a separate backing Block Device reference. Binding a LUN uses the overlay Block Device name as usual (ADR-0034).
