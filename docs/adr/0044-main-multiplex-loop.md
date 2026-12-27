# Main multiplex loop

Main owns a single multiplex loop over running-portal accepts, control listen accepts, control connection tasks, login tasks, Discovery Session tasks, and Main wake. Control connections are accepted freely and serialize only through the Control turn (`tokio::sync::Mutex<ControlState>`); only a Mutex holder may mutate that state. Control tasks do not hold a wake sender. Main wake carries Close all only (for example SIGTERM or SIGINT), which drains and then stops Targets.

## Portals

`portal add` binds and installs the Running portal during the Control turn, so a successful response means Main is already accepting. `portal destroy` closes that listen socket and forgets the Network Portal; a successful response means Main has already stopped accepting. The listen map (`PortalKey` to listener, Portal interface (ADR-0129), and TCP and NOP-In settings (ADR-0147, ADR-0148)) is the only portal registry, and existence of a Network Portal is membership in that map. Main holds a handle to poll it without taking the ControlState mutex, and observes it on each select poll, with no wake or notify on install or take-down: the control task's next `.await` lets Main run again.

Close all and portal accept failure drop the listen the same way, and accept failure is reported. In-flight Login tasks, Connections, and Sessions are not cancelled by portal take-down. Close all aborts in-flight Login tasks, Discovery Session tasks, and control tasks, so cancelled joins while draining are expected. Portal bind and listen run inline through tokio on an IP literal, with no name lookup, so neither waits (ADR-0096).

## Login

Login timeout is the live server-wide `login_timeout` daemon field (integer seconds, default 10, minimum 1), snapshotted onto each Login task at spawn. Expiry closes the socket and returns Failed.

The Login task returns a Login completion and does not enqueue on a Target command channel or spawn a Discovery Session task. Main's multiplex join arm is the only dispatcher: on Normal it takes the Control turn, looks up a running Target, converts the Tokio TCP socket to an `OwnedFd`, and awaits `AddConnection`, which adopts the fd and the Connection's three Buffer regions (ADR-0041). On Discovery it spawns a Discovery Session task with that socket. On Failed, or after Close all has started, it drops any leftover socket and does not dispatch.

Control apply awaits Target command replies on the Control turn (ADR-0038). Async close joins the Target thread with `spawn_blocking`.
