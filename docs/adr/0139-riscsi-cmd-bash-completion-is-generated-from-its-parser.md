# riscsi-cmd's bash completion is generated from its parser

`python3 -m riscsi_cmd.completion` walks the `riscsi-cmd` argparse parser, as `riscsi_cmd.manpage` does for the man page, and prints a standalone bash script: the command tree, each command's options, and the values each option takes, as associative arrays, and one function that reads them. `packaging/build-completion.sh`, which `make completion` and the package build run, writes it, and the package installs it as `/usr/share/bash-completion/completions/riscsi-cmd`, where bash-completion loads it on the first completion of `riscsi-cmd`. The script is not kept in the repository, so it shows what `--help` shows.

Every option that takes a value says what it takes. An option with argparse `choices`, such as `--output`, `--backend` and `--provisioning`, completes those. Any other option declares a kind on its argparse action through `cli._flag(values=...)`: a file, which `--config` extends with `-`, a network interface from `/sys/class/net`, suggested words that are not the only ones allowed, such as `any` and `none` for `--initiator-acl`, or nothing, for numbers, names and iSCSI names. An option built with the `true`/`false` converter takes those two words. The generator refuses an option that takes a value and declares neither, as the man page refuses one without help text, so a new option cannot go without completion unnoticed.

The script follows argparse. The options before the command are offered only there, except `--output`, which every command also offers unless it was given before the command. A group completes its commands, `help` among them, and `help` completes the commands of its group. A command completes its options, and offers `-h` and `--help` only after a `-`. An option already given is offered no more, except `--config` and `--portal-group`, which repeat, and `--portal-groups` and `--portal-group` hide each other. `--option=value` completes as `--option value` does. The script uses the bash-completion API of version 2.12 and later; trixie ships 2.16. The package does not depend on `bash-completion`, because bash reads the directory only when it is installed.

The completion offers nothing that only the server knows, such as Target, Block Device or LUN names. Only root can connect to the packaged service's control socket (ADR-0108), and completion runs as the user who types, even on a line that starts with `sudo`, so it would find nothing for most users, and asking the server would start Python on every Tab.

The tests compare the script with the parser, and drive it under bash with trixie's or the host's bash-completion, setting `COMP_WORDS` and reading `COMPREPLY`. They fail when bash-completion is not installed, and the package build image installs it.

## Considered options

- **Ask `riscsi-cmd` on every Tab**, through a hidden command that a short bash function calls. It could complete names from the server. Rejected: it starts Python on every Tab, and the control socket is root's.
- **`argcomplete`.** Rejected: a runtime dependency, where `riscsi-cmd` has none (ADR-0028), and it starts Python on every Tab too.
- **A hand-written script.** Rejected: it would fall out of step with the parser.
- **A `riscsi-cmd completion bash` command** that prints the script. Rejected: the package installs it, and a wheel or zipapp user can run `python3 -m riscsi_cmd.completion`.
- **A table of values beside the generator**, for options that accept any text. Rejected: it is a second list to keep in step; `--backend` and `--provisioning` became `choices`, which also refuses a typo before anything reaches the server.
- **zsh and fish.** Not offered: the script is written and tested for bash only.
