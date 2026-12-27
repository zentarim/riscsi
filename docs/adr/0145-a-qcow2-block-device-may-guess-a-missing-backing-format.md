# A QCOW2 Block Device may guess a missing Backing format

A QCOW2 Layer that names a Backing file but records no Backing format fails open, unless the Block Device sets `guess_backing_format`. That option is `false` by default, is given only for a QCOW2 Block Device, and is refused for any other backend. With it set, open takes a Backing format guess from the extension of the Backing file's name as the Layer above writes it, in any ASCII case: `.qcow` and `.qcow2` are QCOW2, and `.raw`, `.bin` and `.img` are raw. Any other name fails open with `invalid_params`. A Backing file guessed raw that starts with the QCOW2 magic also fails open: it is most likely a QCOW2 image named `.img`, which raw reads would serve as guest data. A guessed QCOW2 file that is not version 3 fails as any other such file does.

The guess applies to every Layer of the chain, and a recorded Backing format always wins over the name. Nothing writes the guess back to the image. Each guess is logged at warn when the Block Device is added, with its Layer, the Backing file's name and the format, and names `qemu-img rebase -u -F` as the way to record the format. `block_device show` reports the option for a QCOW2 Block Device. `riscsi-cmd` sends it in `block_device add` only when it is true.

Older `qemu-img` wrote overlays without a Backing format, so `guess_backing_format` lets such images be served without first rewriting their headers.

## Considered options

- **Probe the Backing file's contents, as QEMU does.** Rejected: a guest that writes a QCOW2 header at the start of its raw disk turns a later raw Backing file into a QCOW2 one that names any host file it likes. A name in a header that only the host writes cannot be forged by the guest. The magic check only ever refuses, and never opens a file as QCOW2.
- **Take the extension from the resolved path, after symlinks.** Rejected: the name in the header is what `qemu-img info` shows, so the operator can see why a name is refused.
- **Leave `.img` unknown, since QEMU tools use it for both formats.** Rejected: it is the most common name of a raw image, and the magic check refuses a QCOW2 image named `.img`.
- **Write the guessed format into the Layer.** Rejected: Backing files are never written, and a guess saved without the operator would become permanent.
- **A daemon-wide default.** Rejected: whether a name can be trusted depends on the image, so the choice is made per Block Device.
