use std::io::Read;

use xypsa_ondemand_fs_rust::{
    EncryptionType,
    xypsa::{ archive_writer::ArchiveBuilder, random_access_reader::RandomAccessReader },
};

fn main() {
    let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
    builder.add_dir("F:\\VM虚拟机\\VMware-Fusion");
    let writer = builder.build().unwrap();
    let reader = RandomAccessReader::new(writer, 60 * 1024).unwrap();

    println!("index_count: {}", reader.index_count());
    println!("len: {}", reader.len());
    println!("\n按回车键退出...");
    println!("此时可以用任务管理器或其他工具查看进程内存使用量。");

    // 等待用户输入
    let _ = std::io::stdin().read(&mut [0u8]).unwrap();
}
/*
实验数据：
数量  内存(KB)
61442 818960

就计为15K一个
*/
