//! 随机访问读取器
//!
//! 通过预创建索引点实现对 xypsa 归档的随机访问读取。
//! 利用 `ArchiveWriter::new_from` 的零拷贝特性，能够快速定位到任意偏移并读取数据。

use std::collections::{ HashMap, BTreeMap, BTreeSet };
use std::io::Read;
use std::sync::Mutex;

use crate::archive_writer::ArchiveWriter;
use super::error::XypsaError;

/// 索引条目
///
/// 存储一个预计算的 ArchiveWriter 状态及其对应的偏移量。
/// 通过二分查找可以快速定位到最接近目标偏移的索引点。
#[derive(Clone)]
struct IndexEntry {
    /// 该索引点对应的偏移量
    offset: u64,
    /// 该偏移量处的 ArchiveWriter 状态（已 clone）
    writer: ArchiveWriter,
}

impl IndexEntry {
    /// 创建新的索引条目
    fn new(offset: u64, writer: ArchiveWriter) -> Self {
        Self { offset, writer }
    }
}

/// 随机访问读取器
///
/// 提供对 xypsa 归档的随机读取支持。
///
/// # 工作原理
///
/// 1. **初始化阶段**：创建预计算的索引点列表。每个索引点是一个 `ArchiveWriter` 状态，
///    通过 `new_from` 从遍历对象克隆得到。遍历对象是一个 `ArchiveWriter` 对象，但是
///    会在初始化阶段扫描掉整个归档文件，最后销毁。
///
/// 2. **读取阶段**：根据目标偏移查找最近的索引点，使用 `new_from` 克隆该索引点的状态，
///    然后跳过到目标偏移并读取数据。
///
/// 3. **缓存优化**：为了优化连续读取的性能，读取器维护一个缓存容器。
///    当读取完成后，使用的 ArchiveWriter 会被存入缓存，后续如果读取相近位置的数据，
///    可以直接从缓存中获取，避免重复从索引克隆和跳过。
///
/// # 示例
///
/// ```ignore
/// use xypsa::{ArchiveBuilder, EncryptionType, RandomAccessReader};
///
/// // 构建归档
/// let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
/// builder.add_file("test.txt");
/// let writer = builder.build()?;
///
/// // 创建随机访问读取器
/// let reader = RandomAccessReader::new(writer, 5000, 20)?; // 5000个索引点，20个缓存节点
///
/// // 随机读取
/// let data = reader.read_chunk(500, 100)?; // 从偏移 500 读取 100 字节
/// ```
#[allow(dead_code)]
pub struct RandomAccessReader {
    /// 索引条目列表，按偏移量升序排列
    index_entries: Vec<IndexEntry>,
    /// 归档总大小
    total_size: u64,
    /// 缓存互斥锁
    cache_lock: Mutex<()>,
    /// 缓存容器：offset -> (ArchiveWriter, 插入ID)
    cache: HashMap<u64, (ArchiveWriter, u64)>,
    /// 缓存索引: 有序存储offset
    cache_index: BTreeSet<u64>,
    /// 缓存顺序：插入ID -> offset，用于淘汰最老的数据
    cache_order: BTreeMap<u64, u64>,
    /// 下一个插入ID
    next_id: u64,
    /// 缓存容量上限
    cache_capacity: usize,
}

impl RandomAccessReader {
    /// 创建随机访问读取器
    ///
    /// # 参数
    ///
    /// * `writer` - 基础 ArchiveWriter
    /// * `index_count` - 索引点个数上限。一个索引点大约占用15~20KB内存，按需调整。
    /// * `cache_capacity` - 缓存容量上限。按需调整。
    ///
    /// # 返回
    ///
    /// 初始化后的 RandomAccessReader
    ///
    /// # 错误
    ///
    /// * 如果归档大小计算失败
    pub fn new(
        writer: ArchiveWriter,
        index_count: u64,
        cache_capacity: usize
    ) -> Result<Self, XypsaError> {
        let total_size = writer.len();
        let mut index_entries = Vec::new();

        // 创建第一个索引点（偏移量 0）
        let first_writer = ArchiveWriter::new_from(&writer)?;
        index_entries.push(IndexEntry::new(0, first_writer));

        if index_count <= 1 {
            return Ok(Self {
                index_entries,
                total_size,
                cache_lock: Mutex::new(()),
                cache: HashMap::new(),
                cache_index: BTreeSet::new(),
                cache_order: BTreeMap::new(),
                next_id: 0,
                cache_capacity,
            });
        }

        // 创建预计算的索引点
        let index_interval = std::cmp::max(total_size / index_count, 1);
        let mut current_offset = 0u64;
        let mut remaining_size = total_size;

        while remaining_size > index_interval {
            current_offset += index_interval;
            remaining_size -= index_interval;

            // 从最后一个索引点克隆并 skip 到目标位置
            let last_entry = index_entries.last().unwrap();
            let mut new_writer = ArchiveWriter::new_from(&last_entry.writer)?;
            new_writer.skip(current_offset)?;

            index_entries.push(IndexEntry::new(current_offset, new_writer));
        }

        // 添加最后一个索引点（从断点到文件末尾）
        let last_entry = index_entries.last().unwrap();
        let mut last_writer = ArchiveWriter::new_from(&last_entry.writer)?;
        last_writer.skip(total_size)?;
        index_entries.push(IndexEntry::new(total_size, last_writer));

        Ok(Self {
            index_entries,
            total_size,
            cache_lock: Mutex::new(()),
            cache: HashMap::new(),
            cache_index: BTreeSet::new(),
            cache_order: BTreeMap::new(),
            next_id: 0,
            cache_capacity,
        })
    }

    /// 获取归档总大小
    #[inline]
    pub fn len(&self) -> u64 {
        self.total_size
    }

    /// 检查归档是否为空
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.total_size == 0
    }

    /// 获取索引点数量
    #[inline]
    pub fn index_count(&self) -> usize {
        self.index_entries.len()
    }

    /// 获取当前缓存大小
    #[inline]
    pub fn cache_len(&self) -> usize {
        self.cache.len()
    }

    /// 查找最接近目标偏移的索引点
    ///
    /// 返回偏移量最大的、满足 `entry.offset <= target_offset` 的索引点的下标。
    fn find_nearest_index(&self, target_offset: u64) -> usize {
        // 使用二分查找
        let mut left = 0;
        let mut right = self.index_entries.len().saturating_sub(1);

        while left < right {
            let mid = (left + right + 1) / 2;
            if self.index_entries[mid].offset <= target_offset {
                left = mid;
            } else {
                right = mid - 1;
            }
        }

        left
    }

    /// 读取指定偏移和长度的数据
    ///
    /// # 参数
    ///
    /// * `offset` - 目标偏移量（从归档开头开始计算）
    /// * `length` - 要读取的字节数（超出文件大小会截断到最后一个能读出的字节）
    ///
    /// # 返回
    ///
    /// 读取的数据字节数组
    ///
    /// # 错误
    ///
    /// * 如果 `offset` 超出归档范围
    /// * 如果读取过程中发生 I/O 错误
    pub fn read_chunk(&mut self, offset: u64, length: u64) -> Result<Vec<u8>, XypsaError> {
        // 检查范围
        if offset > self.total_size {
            return Err(XypsaError::OffsetOutOfRange(offset, self.total_size));
        }

        // 1. 缓存为空，正常走索引流程
        let mut reader = if self.cache.is_empty() {
            let nearest_index = self.find_nearest_index(offset);
            let index_entry = &self.index_entries[nearest_index];
            ArchiveWriter::new_from(&index_entry.writer)?
        } else {
            // 加锁保证最基本的安全
            let _lock = self.cache_lock.lock().unwrap();
            // 2. 缓存不为空，查找精确匹配
            if let Some((cached, id)) = self.cache.remove(&offset) {
                // 精确命中，直接使用
                // 从 cache_order 中移除
                self.cache_order.remove(&id);
                self.cache_index.remove(&offset);
                cached
            } else {
                // 3. 没有精确匹配，查找小于等于 offset 且最近的缓存项
                let closest_cache_offset = self.cache_index
                    .range(..offset + 1)
                    .next_back()
                    .copied();
                if let Some(closest_offset) = closest_cache_offset {
                    // 4. 比较索引和缓存哪个更接近
                    let nearest_index = self.find_nearest_index(offset);
                    let index_entry = &self.index_entries[nearest_index];
                    let index_distance = offset.saturating_sub(index_entry.offset);
                    let cache_distance = offset.saturating_sub(closest_offset);

                    if cache_distance <= index_distance {
                        // 缓存更近：从缓存克隆，用克隆体交换缓存中的数据
                        match self.cache.get(&closest_offset) {
                            Some((cached, id)) => {
                                let aw = ArchiveWriter::new_from(cached)?;
                                if let Some(old) = self.cache.insert(closest_offset, (aw, *id)) {
                                    // 返回置换出来的
                                    old.0
                                } else {
                                    // 只能用索引了
                                    ArchiveWriter::new_from(&index_entry.writer)?
                                }
                            }
                            None => {
                                // 回退到走索引
                                ArchiveWriter::new_from(&index_entry.writer)?
                            }
                        }
                    } else {
                        // 索引更近：直接走索引流程
                        ArchiveWriter::new_from(&index_entry.writer)?
                    }
                } else {
                    // 没有找到小于等于 offset 的缓存项，正常从索引查找
                    let nearest_index = self.find_nearest_index(offset);
                    let index_entry = &self.index_entries[nearest_index];
                    ArchiveWriter::new_from(&index_entry.writer)?
                }
            }
        };
        if reader.offset() < offset {
            reader.skip(offset)?;
        }

        // 5. 读取数据
        let mut buffer = vec![0u8; length as usize];
        let read = reader.read(&mut buffer)?;
        buffer.truncate(read);

        // 6. 插入缓存
        {
            // 加锁保证最基本的安全
            let _lock = self.cache_lock.lock().unwrap();
            // 处理插入ID
            let insert_id = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id == 0 {
                // 发生id环绕事故，清空所有缓存
                self.cache.clear();
                self.cache_index.clear();
                self.cache_order.clear();
            }

            // 检查容量上限，淘汰最老的数据
            if self.cache.len() >= self.cache_capacity {
                if let Some((&oldest_id, &oldest_offset)) = self.cache_order.iter().next() {
                    self.cache.remove(&oldest_offset);
                    self.cache_index.remove(&oldest_offset);
                    self.cache_order.remove(&oldest_id);
                }
            }

            // 向哈希表和B树插入缓存数据
            let new_offset = reader.offset();
            self.cache.insert(new_offset, (reader, insert_id));
            self.cache_index.insert(new_offset);
            self.cache_order.insert(insert_id, new_offset);
        }

        Ok(buffer)
    }

    /// 读取分卷的指定块数据
    ///
    /// 用于读取分卷归档中的数据。自动将 `split_index * split_size + offset` 转换为绝对偏移。
    ///
    /// # 参数
    ///
    /// * `split_index` - 分卷索引（从 0 开始）
    /// * `split_size` - 分卷大小（字节数）
    /// * `offset` - 分卷内的偏移量
    /// * `length` - 要读取的字节数
    ///
    /// # 返回
    ///
    /// 读取的数据字节数组
    ///
    /// # 错误
    ///
    /// * 如果计算后的offset超出归档文件的总长度
    /// * 如果读取过程中发生 I/O 错误
    pub fn read_split_chunk(
        &mut self,
        split_index: usize,
        split_size: u64,
        offset: u64,
        length: u64
    ) -> Result<Vec<u8>, XypsaError> {
        let absolute_offset = (split_index as u64) * split_size + offset;
        self.read_chunk(absolute_offset, length)
    }
}

#[cfg(test)]
mod tests {
    use super::super::archive_writer::{ ArchiveBuilder, EncryptionType };
    use super::RandomAccessReader;

    #[test]
    fn test_random_access_basic() {
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        let reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        assert!(reader.len() > 0);
        assert!(!reader.is_empty());
        assert!(reader.index_count() > 0);
    }

    #[test]
    fn test_random_access_read_chunk() {
        // 构建归档
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        // 创建随机访问读取器
        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t1.xypsa").unwrap();

        // 读取不同位置的数据并验证
        let test_cases = vec![(0, 100), (50, 50), (100, 200), (reader.len() - 100, 100)];

        for (offset, length) in test_cases {
            let data = reader.read_chunk(offset, length).unwrap();
            let expected = &archive_data[offset as usize..(offset + length) as usize];
            assert_eq!(data.as_slice(), expected, "Failed at offset {}", offset);
        }
    }

    #[test]
    fn test_random_access_sequential_read() {
        // 构建归档
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        // 创建随机访问读取器
        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t1.xypsa").unwrap();

        // 顺序读取整个归档
        let mut total_read = 0u64;
        let chunk_size = 500u64;

        while total_read < reader.len() {
            let to_read = std::cmp::min(chunk_size, reader.len() - total_read);
            let data = reader.read_chunk(total_read, to_read).unwrap();
            let expected = &archive_data[total_read as usize..(total_read + to_read) as usize];
            assert_eq!(data.as_slice(), expected);
            total_read += to_read;
        }
    }

    #[test]
    fn test_random_access_split_read() {
        // 构建归档
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        // 创建随机访问读取器
        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t1.xypsa").unwrap();

        // 测试分卷读取
        let split_size = 1000u64;
        let split_index = 1;
        let offset = 50;
        let length = 100;

        let data = reader.read_split_chunk(split_index, split_size, offset, length).unwrap();
        let absolute_offset = (split_index as u64) * split_size + offset;
        let expected = &archive_data[absolute_offset as usize..(absolute_offset + length) as usize];
        assert_eq!(data.as_slice(), expected);
    }

    #[test]
    fn test_random_access_with_encryption() {
        let mut builder = ArchiveBuilder::new(EncryptionType::EncryptDataOnly, Some("password"));
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let writer = builder.build().unwrap();

        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t2.xypsa").unwrap();

        // 读取数据
        let data = reader.read_chunk(1000, 100).unwrap();
        assert_eq!(data.as_slice(), &archive_data[1000..1100]);
    }

    #[test]
    fn test_random_access_with_encryption_all() {
        let mut builder = ArchiveBuilder::new(
            EncryptionType::EncryptIndexAndData,
            Some("password")
        );
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let writer = builder.build().unwrap();

        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t3.xypsa").unwrap();

        // 读取数据
        let data = reader.read_chunk(20, 1000).unwrap();
        assert_eq!(data.as_slice(), &archive_data[20..1020]);
    }

    #[test]
    fn test_random_access_error_cases() {
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        let mut reader = RandomAccessReader::new(writer, 50, 100).unwrap();

        // 测试长度超出范围的读取
        assert!(reader.read_chunk(0, 100000).unwrap() == std::fs::read("./test/t1.xypsa").unwrap());
        // 测试偏移量超范围的读取
        assert!(reader.read_chunk(100000, 100).is_err());
    }

    #[test]
    fn test_cache_behavior() {
        // 构建归档
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        // 创建随机访问读取器，使用较少的索引点个数
        let mut reader = RandomAccessReader::new(writer, 3, 10).unwrap();

        // 读取内容一定正确的标准文件
        let archive_data = std::fs::read("./test/t1.xypsa").unwrap();

        // 验证用户描述的缓存场景：
        // 1. 请求100开始读20：索引中查找
        let data1 = reader.read_chunk(100, 20).unwrap();
        assert_eq!(data1.as_slice(), &archive_data[100..120]);
        assert_eq!(reader.cache_len(), 1); // 缓存1个

        // 2. 请求120开始读20：缓存命中(1产生的对象)
        let data2 = reader.read_chunk(120, 20).unwrap();
        assert_eq!(data2.as_slice(), &archive_data[120..140]);
        assert_eq!(reader.cache_len(), 1); // 仍为1，因为精确命中后直接取出了

        // 3. 请求400开始读20：索引中查找
        let data3 = reader.read_chunk(400, 20).unwrap();
        assert_eq!(data3.as_slice(), &archive_data[400..420]);
        assert_eq!(reader.cache_len(), 2); // 新增1个缓存

        // 4. 请求140开始读30：缓存命中(1产生的对象)
        let data4 = reader.read_chunk(140, 30).unwrap();
        assert_eq!(data4.as_slice(), &archive_data[140..170]);
        assert_eq!(reader.cache_len(), 2); // 仍为2，因为精确命中了

        // 5. 请求420开始读40：缓存命中(3产生的对象)
        let data5 = reader.read_chunk(421, 40).unwrap();
        assert_eq!(data5.as_slice(), &archive_data[421..461]);
        assert_eq!(reader.cache_len(), 3); // 新增一个
        // 发生了缓存不完全命中，取出对象后把对象的克隆体交换进去了，缓存数量不变
        // 读取数据后，因为偏移量不同且容量足够，就又新增缓存了

        // 6. 请求461开始读20：缓存命中(3产生的对象)
        let data6 = reader.read_chunk(461, 20).unwrap();
        assert_eq!(data6.as_slice(), &archive_data[461..481]);
        assert_eq!(reader.cache_len(), 3); // 仍为3，因为精确命中了
    }

    #[test]
    fn test_cache_eviction() {
        // 构建归档
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let writer = builder.build().unwrap();

        // 创建随机访问读取器，使用较小的索引个数，确保缓存命中。所以较小容量，方便淘汰。
        let mut reader = RandomAccessReader::new(writer, 5, 2).unwrap();

        // 使用连续读取让缓存命中
        // 读取 50：索引查找
        let _ = reader.read_chunk(50, 20).unwrap(); // 新增缓存off=70, id=0
        // 读取 60：索引查找
        let _ = reader.read_chunk(60, 20).unwrap(); // 新增缓存off=80, id=1
        // 读取 90：索引查找，触发缓存淘汰
        let _ = reader.read_chunk(90, 20).unwrap(); // 新增缓存off=110, id=2

        // 窥探内部状态
        assert!(reader.next_id == 3);
        assert!(reader.cache.len() == 2);
        assert!(reader.cache_order.len() == 2);
        // 第一个缓存被淘汰
        assert!(!reader.cache_order.contains_key(&0));
        assert!(!reader.cache.contains_key(&70));
        // 剩下的仍然存在
        assert!(reader.cache_order.contains_key(&1));
        assert!(reader.cache.contains_key(&80));
        assert!(reader.cache_order.contains_key(&2));
        assert!(reader.cache.contains_key(&110));
    }
}
