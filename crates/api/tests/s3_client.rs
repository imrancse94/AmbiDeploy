//! The S3 client against the in-process mock: probe, single PUT,
//! multipart upload, download and delete.

mod support;

use ambideploy_api::remote::S3;
use support::s3mock;

#[tokio::test]
async fn s3_single_and_multipart_roundtrip() {
    let (endpoint, store) = s3mock::start().await;
    let s3 = S3::new(&endpoint, "us-east-1", "bkt", "pre/fix", "AK", "SK", true)
        .unwrap()
        .with_limits(1024 * 1024, 300 * 1024);
    s3.probe().await.unwrap();
    assert!(
        store.objects.lock().unwrap().is_empty(),
        "probe object removed"
    );

    let dir = std::env::temp_dir().join(format!("ambi-s3-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, size) in [("small", 1000usize), ("big", 1024 * 1024 + 700 * 1024 + 3)] {
        let data: Vec<u8> = (0..size).map(|i| (i % 253) as u8).collect();
        let src = dir.join(name);
        std::fs::write(&src, &data).unwrap();
        let key = s3.key(&format!("databases/x/{name}.ambibak"));
        s3.put_file(&key, &src).await.unwrap();
        assert_eq!(
            store
                .objects
                .lock()
                .unwrap()
                .get(&format!("bkt/{key}"))
                .unwrap(),
            &data
        );
        let back = dir.join(format!("{name}.back"));
        s3.get_to_file(&key, &back).await.unwrap();
        assert_eq!(std::fs::read(&back).unwrap(), data);
        s3.delete(&key).await.unwrap();
        // deleting a missing object is fine
        s3.delete(&key).await.unwrap();
        assert!(s3.get_to_file(&key, &dir.join("missing")).await.is_err());
    }
    assert_eq!(*store.multipart_completed.lock().unwrap(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
}
