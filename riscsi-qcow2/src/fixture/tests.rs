use super::*;

use crate::image::Qcow2Image;
use crate::test_dir::TempDir;

#[test]
fn empty_image_opens() {
    let dir = TempDir::new("fixture");
    let path = dir.path().join("empty.qcow2");
    write_image(&path, &ImageSpec::empty(65_536)).unwrap();
    let image = Qcow2Image::open(&path).unwrap().0;
    assert_eq!(image.virtual_size(), 65_536);
    assert_eq!(image.cluster_size(), 512);
    assert_eq!(image.layer_count(), 1);
}
