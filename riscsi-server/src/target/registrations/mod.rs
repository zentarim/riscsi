//! The Registrations of each LUN on a Target, the Reservation key each I_T
//! nexus holds, and the Persistent reservation they make, all kept apart from
//! the Sessions between the ports (SPC-3 5.6, ADR-0117, ADR-0118).
//!
//! A Registration names its I_T nexus: the Initiator port, and the Target
//! port by its TPGT, which is also its relative target port identifier.
//! Every table is scanned, as the nexus lists are (ADR-0055).

use riscsi_scsi::{
    FullStatus, LunNumber, PreemptList, RegisterList, ReservationType, Restriction, SenseData,
    read_full_status_data, read_keys_data, read_reservation_data,
};

/// Most Registrations one LUN holds. They outlive the Sessions that make
/// them, so the cap is what bounds an initiator that keeps changing ISID.
pub const MAX_REGISTRATIONS_PER_LUN: usize = 64;

/// The Initiator port of a Normal Session: its InitiatorName and ISID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitiatorPort<'a> {
    pub name: &'a str,
    pub isid: [u8; 6],
}

/// An Initiator port a Registration names, kept past its Sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortName {
    pub name: String,
    pub isid: [u8; 6],
}

impl PortName {
    #[must_use]
    pub fn is(&self, port: InitiatorPort<'_>) -> bool {
        self.isid == port.isid && self.name == port.name
    }

    #[must_use]
    pub fn as_port(&self) -> InitiatorPort<'_> {
        InitiatorPort {
            name: &self.name,
            isid: self.isid,
        }
    }
}

/// One I_T nexus of a Normal Session: its Initiator port, and the TPGT of
/// the Target port, which names the Target port within the Target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nexus<'a> {
    pub port: InitiatorPort<'a>,
    pub tpgt: u16,
}

impl Nexus<'_> {
    #[must_use]
    pub fn to_name(self) -> NexusName {
        NexusName {
            port: PortName {
                name: self.port.name.to_owned(),
                isid: self.port.isid,
            },
            tpgt: self.tpgt,
        }
    }
}

/// An I_T nexus a Registration names, kept past its Sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NexusName {
    pub port: PortName,
    pub tpgt: u16,
}

impl NexusName {
    #[must_use]
    pub fn is(&self, nexus: Nexus<'_>) -> bool {
        self.tpgt == nexus.tpgt && self.port.is(nexus.port)
    }

    #[must_use]
    pub fn as_nexus(&self) -> Nexus<'_> {
        Nexus {
            port: self.port.as_port(),
            tpgt: self.tpgt,
        }
    }
}

/// `InitiatorName,i,0x<ISID>`, the ISID as twelve lowercase hexadecimal
/// digits, as its TransportID names the port (ADR-0117).
impl std::fmt::Display for PortName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{},i,0x", self.name)?;
        for byte in self.isid {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// The Registrations and Persistent reservation of one LUN, as `lun show`
/// reports them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PersistentReservationStatus {
    pub generation: u32,
    pub reservation: Option<ReservationType>,
    /// In the order they were made.
    pub registrations: Vec<RegistrationStatus>,
}

/// One Registration as `lun show` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationStatus {
    pub port: PortName,
    /// The TPGT of the Target port of its I_T nexus.
    pub tpgt: u16,
    pub key: u64,
    /// It is a Reservation holder: the one that reserved, or any registrant
    /// under an All Registrants type.
    pub holder: bool,
}

/// How a PERSISTENT RESERVE OUT ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProutOutcome {
    /// GOOD. `released` names the I_T nexuses that a RESERVATIONS RELEASED
    /// unit attention goes to on this LUN (SPC-3 5.6.10.2, 5.6.10.3).
    Good {
        released: Vec<NexusName>,
    },
    /// RESERVATION KEY is not the key the I_T nexus holds, or is not zero for
    /// one that holds none, or the reservation is another nexus's (SPC-3
    /// 5.6.8, 6.12.3).
    Conflict,
    Refused(SenseData),
    /// GOOD from CLEAR. `preempted` names the I_T nexuses that a
    /// RESERVATIONS PREEMPTED unit attention goes to on this LUN (SPC-3
    /// 5.6.10.6).
    Cleared {
        preempted: Vec<NexusName>,
    },
    /// GOOD from PREEMPT. `preempted` names the I_T nexuses that lost
    /// their Registration, and any reservation they held with it, which a
    /// REGISTRATIONS PREEMPTED unit attention goes to on this LUN (SPC-3
    /// 5.6.10.4.3, 5.6.10.4.4). `released` names those a RESERVATIONS
    /// RELEASED one goes to (SPC-3 5.6.10.1.2).
    Preempted {
        preempted: Vec<NexusName>,
        released: Vec<NexusName>,
    },
}

impl ProutOutcome {
    /// GOOD, with no unit attention.
    pub const GOOD: Self = Self::Good {
        released: Vec::new(),
    };
}

/// The Registrations of every LUN of a Target that has had one.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Registrations(Vec<LunRegistrations>);

#[derive(Debug, Clone, PartialEq, Eq)]
struct LunRegistrations {
    lun: LunNumber,
    /// PRGENERATION: how many registrations have succeeded on the LU since
    /// it was made or the Target last reset as a power-on (SPC-3 6.11.2).
    generation: u32,
    held: Vec<Registration>,
    /// The type of the Persistent reservation, if one is held.
    reservation: Option<ReservationType>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Registration {
    nexus: NexusName,
    /// Never zero: a key of zero is no Registration.
    key: u64,
    /// It reserved the LU with a type other than All Registrants, which
    /// makes it the one Reservation holder (SPC-3 5.6.9).
    reserved: bool,
}

impl LunRegistrations {
    fn position(&self, nexus: Nexus<'_>) -> Option<usize> {
        self.held
            .iter()
            .position(|registration| registration.nexus.is(nexus))
    }

    /// The Registration at `index` holds the reservation: any of them for an
    /// All Registrants type, else the one that reserved.
    fn is_holder(&self, index: usize) -> bool {
        self.reservation.is_some_and(|kind| {
            kind.is_all_registrants() || self.held.get(index).is_some_and(|held| held.reserved)
        })
    }

    fn release(&mut self) {
        self.reservation = None;
        for registration in &mut self.held {
            registration.reserved = false;
        }
    }

    /// End every Registration that `key` names, or every one for a key of
    /// zero, except that of `keep`. Returns the nexuses that lost one.
    fn remove_keyed(&mut self, key: u64, keep: Option<Nexus<'_>>) -> Vec<NexusName> {
        let mut removed = Vec::new();
        self.held.retain(|registration| {
            let goes = (key == 0 || registration.key == key)
                && keep.is_none_or(|nexus| !registration.nexus.is(nexus));
            if goes {
                removed.push(registration.nexus.clone());
            }
            !goes
        });
        removed
    }

    /// Every registered nexus but `except`.
    fn nexuses_but(&self, except: Option<Nexus<'_>>) -> Vec<NexusName> {
        self.held
            .iter()
            .filter(|registration| except.is_none_or(|nexus| !registration.nexus.is(nexus)))
            .map(|registration| registration.nexus.clone())
            .collect()
    }

    /// The Registration at `index` is gone. A holder of a type other than
    /// All Registrants takes the reservation with it, and so does the last
    /// registrant of an All Registrants one (SPC-3 5.6.10.3). Returns the
    /// nexuses a Registrants Only release goes to as RESERVATIONS RELEASED.
    fn unregister(&mut self, index: usize) -> Vec<NexusName> {
        let removed = self.held.remove(index);
        let Some(kind) = self.reservation else {
            return Vec::new();
        };
        if kind.is_all_registrants() {
            if self.held.is_empty() {
                self.release();
            }
            return Vec::new();
        }
        if !removed.reserved {
            return Vec::new();
        }
        self.release();
        if kind.is_registrants_only() {
            self.nexuses_but(None)
        } else {
            Vec::new()
        }
    }

    /// REGISTER, or REGISTER AND IGNORE EXISTING KEY, as it applies to the
    /// one I_T nexus `nexus`: the outcome to return when it is refused, else
    /// the nexuses a RESERVATIONS RELEASED goes to.
    fn register_nexus(
        &mut self,
        nexus: Nexus<'_>,
        list: RegisterList,
        ignore_existing: bool,
    ) -> Result<Vec<NexusName>, ProutOutcome> {
        let held = self.position(nexus);
        let current = held.map_or(0, |index| self.held[index].key);
        if !ignore_existing && list.reservation_key != current {
            return Err(ProutOutcome::Conflict);
        }
        Ok(match (held, list.service_action_key) {
            (Some(index), 0) => self.unregister(index),
            (Some(index), key) => {
                self.held[index].key = key;
                Vec::new()
            }
            (None, 0) => Vec::new(),
            (None, _) if self.held.len() >= MAX_REGISTRATIONS_PER_LUN => {
                return Err(ProutOutcome::Refused(
                    SenseData::insufficient_registration_resources(),
                ));
            }
            (None, key) => {
                self.held.push(Registration {
                    nexus: nexus.to_name(),
                    key,
                    reserved: false,
                });
                Vec::new()
            }
        })
    }
}

impl Registrations {
    /// READ KEYS parameter data for `lun` (SPC-3 6.11.2). An LU with no
    /// Registration yet reports generation zero and no key.
    #[must_use]
    pub fn read_keys(&self, lun: LunNumber) -> Vec<u8> {
        match self.of(lun) {
            Some(table) => read_keys_data(
                table.generation,
                table.held.iter().map(|registration| registration.key),
            ),
            None => read_keys_data(0, []),
        }
    }

    /// READ RESERVATION parameter data for `lun` (SPC-3 6.11.3): the key of
    /// the holder and the type, when a Persistent reservation is held.
    #[must_use]
    pub fn read_reservation(&self, lun: LunNumber) -> Vec<u8> {
        let Some(table) = self.of(lun) else {
            return read_reservation_data(0, None);
        };
        let held = table.reservation.map(|kind| {
            let key = table
                .held
                .iter()
                .find(|registration| registration.reserved)
                .map_or(0, |holder| holder.key);
            (key, kind)
        });
        read_reservation_data(table.generation, held)
    }

    /// The Registrations of `lun`, its PRGENERATION and the type of its
    /// Persistent reservation. An LU with no Registration yet has generation
    /// zero and none.
    #[must_use]
    pub fn status(&self, lun: LunNumber) -> PersistentReservationStatus {
        let Some(table) = self.of(lun) else {
            return PersistentReservationStatus::default();
        };
        PersistentReservationStatus {
            generation: table.generation,
            reservation: table.reservation,
            registrations: table
                .held
                .iter()
                .enumerate()
                .map(|(index, registration)| RegistrationStatus {
                    port: registration.nexus.port.clone(),
                    tpgt: registration.nexus.tpgt,
                    key: registration.key,
                    holder: table.is_holder(index),
                })
                .collect(),
        }
    }

    /// READ FULL STATUS parameter data for `lun` (SPC-3 6.11.5): each
    /// Registration with its I_T nexus, in the order they were made.
    #[must_use]
    pub fn read_full_status(&self, lun: LunNumber) -> Vec<u8> {
        match self.of(lun) {
            Some(table) => read_full_status_data(
                table.generation,
                table
                    .held
                    .iter()
                    .enumerate()
                    .map(|(index, registration)| FullStatus {
                        key: registration.key,
                        relative_target_port: registration.nexus.tpgt,
                        initiator_name: &registration.nexus.port.name,
                        isid: registration.nexus.port.isid,
                        holds: table.reservation.filter(|_| table.is_holder(index)),
                    }),
            ),
            None => read_full_status_data(0, []),
        }
    }

    /// REGISTER, or REGISTER AND IGNORE EXISTING KEY when `ignore_existing`,
    /// from `nexus` on `lun` (SPC-3 5.6.6 tables 33 and 34). A
    /// SERVICE ACTION RESERVATION KEY of zero ends the nexus's Registration,
    /// and from a nexus that holds none does nothing. Each one that succeeds
    /// counts once in PRGENERATION. A holder that changes its key keeps the
    /// reservation, and one that unregisters may release it (SPC-3
    /// 5.6.10.3).
    ///
    /// With ALL_TG_PT, the request then goes to the same Initiator port
    /// through each other of `target_ports`, as if it came through each
    /// (SPC-3 6.12.3). Through one where it would conflict or find no room,
    /// it changes nothing, and the status is that of `nexus` alone.
    pub fn register(
        &mut self,
        lun: LunNumber,
        nexus: Nexus<'_>,
        list: RegisterList,
        ignore_existing: bool,
        target_ports: &[u16],
    ) -> ProutOutcome {
        let position = self.table_position(lun);
        let table = &mut self.0[position];
        let mut released = match table.register_nexus(nexus, list, ignore_existing) {
            Ok(released) => released,
            Err(refused) => return refused,
        };
        if list.all_target_ports {
            for &tpgt in target_ports.iter().filter(|&&tpgt| tpgt != nexus.tpgt) {
                let other = Nexus {
                    port: nexus.port,
                    tpgt,
                };
                if let Ok(more) = table.register_nexus(other, list, ignore_existing) {
                    released.extend(more);
                }
            }
            released.retain(|name| table.position(name.as_nexus()).is_some());
        }
        table.generation = table.generation.wrapping_add(1);
        ProutOutcome::Good { released }
    }

    /// RESERVE of `kind` from `port` on `lun` with RESERVATION KEY `key`
    /// (SPC-3 5.6.8). Only a registered port reserves, with the key it
    /// holds. A holder that asks for the type held changes nothing, and any
    /// other request while a reservation is held conflicts. PRGENERATION
    /// stays (SPC-3 6.11.2).
    pub fn reserve(
        &mut self,
        lun: LunNumber,
        nexus: Nexus<'_>,
        key: u64,
        kind: ReservationType,
    ) -> ProutOutcome {
        let Some(table) = self.of_mut(lun) else {
            return ProutOutcome::Conflict;
        };
        let Some(index) = table
            .position(nexus)
            .filter(|index| table.held[*index].key == key)
        else {
            return ProutOutcome::Conflict;
        };
        match table.reservation {
            None => {
                table.reservation = Some(kind);
                table.held[index].reserved = !kind.is_all_registrants();
                ProutOutcome::GOOD
            }
            Some(held) if held == kind && table.is_holder(index) => ProutOutcome::GOOD,
            Some(_) => ProutOutcome::Conflict,
        }
    }

    /// RELEASE of `kind` from `port` on `lun` with RESERVATION KEY `key`
    /// (SPC-3 5.6.10.2). Only a registered port releases, with the key it
    /// holds. With no reservation, or from a registrant that does not hold
    /// it, nothing changes and the status is GOOD. A holder that names
    /// another type gets INVALID RELEASE OF PERSISTENT RESERVATION. A
    /// Registrants Only or All Registrants release tells every other
    /// registered port. PRGENERATION stays (SPC-3 6.11.2).
    pub fn release(
        &mut self,
        lun: LunNumber,
        nexus: Nexus<'_>,
        key: u64,
        kind: ReservationType,
    ) -> ProutOutcome {
        let Some(table) = self.of_mut(lun) else {
            return ProutOutcome::Conflict;
        };
        let Some(index) = table
            .position(nexus)
            .filter(|index| table.held[*index].key == key)
        else {
            return ProutOutcome::Conflict;
        };
        let Some(held) = table.reservation.filter(|_| table.is_holder(index)) else {
            return ProutOutcome::GOOD;
        };
        if held != kind {
            return ProutOutcome::Refused(SenseData::invalid_release_of_persistent_reservation());
        }
        table.release();
        let released = if held.admits_registrants() {
            table.nexuses_but(Some(nexus))
        } else {
            Vec::new()
        };
        ProutOutcome::Good { released }
    }

    /// CLEAR from `port` on `lun` with RESERVATION KEY `key` (SPC-3
    /// 5.6.10.6). Only a registered port clears, with the key it holds. Every
    /// Registration and the reservation go, every other registered port is
    /// told, and PRGENERATION counts it (SPC-3 6.11.2).
    pub fn clear_lun(&mut self, lun: LunNumber, nexus: Nexus<'_>, key: u64) -> ProutOutcome {
        let Some(table) = self.of_mut(lun) else {
            return ProutOutcome::Conflict;
        };
        if !table
            .position(nexus)
            .is_some_and(|index| table.held[index].key == key)
        {
            return ProutOutcome::Conflict;
        }
        let preempted = table.nexuses_but(Some(nexus));
        table.held.clear();
        table.reservation = None;
        table.generation = table.generation.wrapping_add(1);
        ProutOutcome::Cleared { preempted }
    }

    /// PREEMPT from `port` on `lun`, to take a reservation of `kind`, None
    /// when SCOPE or TYPE name none (SPC-3 5.6.10.4, table 38, figure 3).
    /// Only a registered port preempts, with the key it holds, and a SERVICE
    /// ACTION RESERVATION KEY that no port holds conflicts.
    ///
    /// A key that names the holder, or zero under an All Registrants type,
    /// preempts the reservation: every other port with that key, or every
    /// other port for zero, loses its Registration, and `port` holds a
    /// reservation of `kind`. When that replaces a Registrants Only type
    /// with another type, every other port still registered hears of the
    /// release (SPC-3 5.6.10.1.2). A holder that names its own key keeps its
    /// Registration (SPC-3 5.6.10.4.3).
    ///
    /// Any other key ends every Registration that holds it, `port`'s own
    /// included, and leaves the reservation alone, but for an All
    /// Registrants one whose last registrant goes. Zero there is INVALID
    /// FIELD IN PARAMETER LIST. PRGENERATION counts each PREEMPT that
    /// returns GOOD (SPC-3 6.11.2).
    pub fn preempt(
        &mut self,
        lun: LunNumber,
        nexus: Nexus<'_>,
        list: PreemptList,
        kind: Option<ReservationType>,
    ) -> ProutOutcome {
        let Some(table) = self.of_mut(lun) else {
            return ProutOutcome::Conflict;
        };
        if !table
            .position(nexus)
            .is_some_and(|index| table.held[index].key == list.reservation_key)
        {
            return ProutOutcome::Conflict;
        }
        let key = list.service_action_key;
        if key != 0
            && !table
                .held
                .iter()
                .any(|registration| registration.key == key)
        {
            return ProutOutcome::Conflict;
        }
        let before = table.reservation;
        let takes = match before {
            Some(held) if held.is_all_registrants() => key == 0,
            Some(_) => table
                .held
                .iter()
                .any(|registration| registration.reserved && registration.key == key),
            None => false,
        };
        if !takes {
            if key == 0 {
                return ProutOutcome::Refused(SenseData::invalid_field_in_parameter_list());
            }
            let mut preempted = table.remove_keyed(key, None);
            preempted.retain(|removed| !removed.is(nexus));
            if before.is_some_and(ReservationType::is_all_registrants) && table.held.is_empty() {
                table.release();
            }
            table.generation = table.generation.wrapping_add(1);
            return ProutOutcome::Preempted {
                preempted,
                released: Vec::new(),
            };
        }
        let Some(kind) = kind else {
            return ProutOutcome::Refused(SenseData::invalid_field_in_cdb());
        };
        let preempted = table.remove_keyed(key, Some(nexus));
        table.release();
        table.reservation = Some(kind);
        if let Some(index) = table.position(nexus) {
            table.held[index].reserved = !kind.is_all_registrants();
        }
        let released = if before.is_some_and(|held| held.is_registrants_only() && held != kind) {
            table.nexuses_but(Some(nexus))
        } else {
            Vec::new()
        };
        table.generation = table.generation.wrapping_add(1);
        ProutOutcome::Preempted {
            preempted,
            released,
        }
    }

    /// The I_T nexuses a PREEMPT AND ABORT of `key` on `lun` aborts the
    /// tasks of, asked before the PREEMPT runs: every nexus registered with
    /// `key`, whether or not it holds the reservation, or every registered
    /// nexus for zero, which only an All Registrants reservation accepts
    /// (SPC-3 5.6.10.5). The issuer is among them when it holds `key`.
    #[must_use]
    pub fn nexuses_keyed(&self, lun: LunNumber, key: u64) -> Vec<NexusName> {
        self.of(lun).map_or_else(Vec::new, |table| {
            table
                .held
                .iter()
                .filter(|registration| key == 0 || registration.key == key)
                .map(|registration| registration.nexus.clone())
                .collect()
        })
    }

    /// A Persistent reservation is held on `lun`. The first test of every
    /// command, so that one on a LUN with none looks up nothing more.
    #[inline]
    #[must_use]
    pub fn is_reserved(&self, lun: LunNumber) -> bool {
        self.of(lun)
            .is_some_and(|table| table.reservation.is_some())
    }

    /// An I_T nexus holds a Registration on `lun`, as the holder of a
    /// Persistent reservation always does.
    #[must_use]
    pub fn is_registered(&self, lun: LunNumber) -> bool {
        self.of(lun).is_some_and(|table| !table.held.is_empty())
    }

    /// How the Persistent reservation of `lun` bears on the commands of
    /// `nexus`: None when there is none, or when `nexus` holds it.
    #[must_use]
    pub fn restriction(&self, lun: LunNumber, nexus: Nexus<'_>) -> Option<Restriction> {
        let table = self.of(lun)?;
        let kind = table.reservation?;
        let index = table.position(nexus);
        if index.is_some_and(|index| table.is_holder(index)) {
            return None;
        }
        let registered = index.is_some();
        Some(Restriction {
            excluded: (!(kind.admits_registrants() && registered)).then(|| kind.excludes()),
            registered,
        })
    }

    /// `lun` is gone, and with it every Registration and its PRGENERATION. A
    /// LUN added later at that number is a new LU.
    pub fn forget_lun(&mut self, lun: LunNumber) {
        self.0.retain(|table| table.lun != lun);
    }

    /// A power-on: with `APTPL=0`, which is all riscsi keeps, every
    /// Registration and Persistent reservation goes and PRGENERATION is zero
    /// again (SPC-3 6.11.2, 6.12.3).
    pub fn clear(&mut self) {
        self.0.clear();
    }

    fn of(&self, lun: LunNumber) -> Option<&LunRegistrations> {
        self.0.iter().find(|table| table.lun == lun)
    }

    fn of_mut(&mut self, lun: LunNumber) -> Option<&mut LunRegistrations> {
        self.0.iter_mut().find(|table| table.lun == lun)
    }

    fn table_position(&mut self, lun: LunNumber) -> usize {
        if let Some(position) = self.0.iter().position(|table| table.lun == lun) {
            return position;
        }
        self.0.push(LunRegistrations {
            lun,
            generation: 0,
            held: Vec::new(),
            reservation: None,
        });
        self.0.len() - 1
    }
}

#[cfg(test)]
mod tests;
