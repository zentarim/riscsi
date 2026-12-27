use super::*;

#[test]
fn default_lun0_peripheral_type_is_storage_array_controller() {
    let config = ScsiGlobalConfig::default();
    assert_eq!(config.lun0_peripheral_type, 0x0C);
}
