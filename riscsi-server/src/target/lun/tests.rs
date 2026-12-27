use super::*;
use riscsi_scsi::LunNumber;

#[test]
fn administrative_lun_identity() {
    let lun = Lun::administrative();
    assert!(lun.is_administrative());
    assert!(lun.binding().is_none());
}

#[test]
fn data_lun_rejects_number_zero() {
    let err = Lun::data(LunNumber::ADMINISTRATIVE, None, false).unwrap_err();
    assert!(err.contains("administrative"));
}

#[test]
fn unbound_data_lun_has_no_binding() {
    let lun = Lun::data(LunNumber::new(2), None, false).unwrap();
    assert!(!lun.is_administrative());
    assert!(lun.binding().is_none());
}

#[test]
fn bound_data_lun_records_its_binding() {
    let mut lun = Lun::data(LunNumber::new(1), Some(DeviceSlot::new(3)), false).unwrap();
    assert_eq!(lun.binding(), Some(DeviceSlot::new(3)));
    assert_eq!(lun.take_binding(), Some(DeviceSlot::new(3)));
    assert_eq!(lun.binding(), None);
}

#[test]
fn a_data_lu_starts_active_and_keeps_its_state() {
    let mut lun = Lun::data(LunNumber::new(1), None, false).expect("data LUN");
    assert_eq!(lun.state(), Some(LuState::default()));
    assert_eq!(lun.state().expect("state").power, Power::Active);
    lun.state_mut().expect("state").power = Power::Stopped;
    assert_eq!(lun.state().expect("state").power, Power::Stopped);
}

#[test]
fn the_administrative_lun_has_no_state() {
    let mut lun = Lun::administrative();
    assert_eq!(lun.state(), None);
    assert!(lun.state_mut().is_none());
}

#[test]
fn only_draining_and_erasing_hold_the_lu() {
    assert_eq!(FormatState::Idle.running(), None);
    assert_eq!(FormatState::Corrupt.running(), None);
    assert_eq!(FormatState::Draining.running(), Some(0));
    assert_eq!(FormatState::InProgress { progress: 9 }.running(), Some(9));
}
