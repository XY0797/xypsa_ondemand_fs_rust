use std::fs::File;
use std::io::{ self, Read, Seek, SeekFrom };
use std::path::{ Path, PathBuf };
use std::sync::Arc;

use bytes::{ Buf as _, BufMut as _, BytesMut };

use rand::RngCore;

use super::constants::*;
use super::digest::{ HmacSha256Digest, Sha256Digest, XypsaDigest };
use super::encryptor::{ Aes256CfbEncryptor, NotEncryptor, XypsaEncryptor };
use super::error::XypsaError;
use super::index_item::{ EntityType, IndexItem };

/// 加密类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionType {
    /// 不加密
    None = 0,
    /// 只加密文件数据区内容
    EncryptDataOnly = 1,
    /// 加密索引区和文件数据区的所有内容
    EncryptIndexAndData = 2,
}

impl EncryptionType {
    /// 从 u8 值转换为 EncryptionType
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(EncryptionType::None),
            1 => Some(EncryptionType::EncryptDataOnly),
            2 => Some(EncryptionType::EncryptIndexAndData),
            _ => None,
        }
    }

    /// 转换为 u8 值
    pub fn to_u8(self) -> u8 {
        self as u8
    }

    /// 是否需要 IV
    pub fn needs_iv(self) -> bool {
        self != EncryptionType::None
    }

    /// 是否需要加密
    pub fn needs_encryption(self) -> bool {
        self != EncryptionType::None
    }

    /// 是否需要加密索引区
    pub fn needs_encrypt_index(self) -> bool {
        self == EncryptionType::EncryptIndexAndData
    }

    /// 是否使用 HMAC 校验
    pub fn uses_hmac(self) -> bool {
        self != EncryptionType::None
    }
}

/// 生成阶段
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenerationPhase {
    /// 元数据区
    Metadata,
    /// 索引区
    Index,
    /// 文件数据区-写入文件头（实体ID）
    FileHeader,
    /// 文件数据区-写入文件内容
    FileData,
    /// 完成
    Done,
}

/// 索引区配置（不加密版本）
#[derive(Clone)]
pub struct ArchiveConfig {
    /// 文件备注文本
    comment: String,
    /// 索引项列表
    indexes: Vec<IndexItem>,
    /// 文件索引项在indexes中的下标
    file_indexes: Vec<usize>,
    /// 文件数据区总大小
    total_data_size: u64,
}

/// 加密档案配置
#[derive(Clone)]
pub struct EncryptionArchiveConfig {
    /// 文件备注文本
    comment: String,
    /// IV 向量
    iv: [u8; 16],
    /// 索引项列表
    indexes: Vec<IndexItem>,
    /// 文件索引项在indexes中的下标
    file_indexes: Vec<usize>,
    /// 文件数据区总大小
    total_data_size: u64,
}

/// 档案写入器
pub enum ArchiveWriter {
    /// 无加密版本
    NoEncryption {
        /// 共享配置
        config: Arc<ArchiveConfig>,
        /// 当前生成阶段
        phase: GenerationPhase,
        /// 内部缓冲区
        buffer: BytesMut,
        /// 当前已经读出的字节数量
        offset: u64,
        /// 元数据区校验器
        metadata_digest: Sha256Digest,
        /// 索引区校验器
        index_digest: Sha256Digest,
        /// 全局校验器
        global_digest: Sha256Digest,
        /// 当前文件在config.file_indexes中的索引
        current_file_idx: u64,
        /// 当前文件已读取偏移量
        current_file_read_offset: u64,
        /// 当前文件大小
        current_file_size: u64,
        /// 当前文件校验器
        current_file_digest: Sha256Digest,
        /// 当前文件对象
        current_file: Option<File>,
    },
    /// 加密版本
    Encrypted {
        /// 共享配置
        config: Arc<EncryptionArchiveConfig>,
        /// 当前生成阶段
        phase: GenerationPhase,
        /// 内部缓冲区
        buffer: BytesMut,
        /// 当前已经读出的字节数量
        offset: u64,
        /// 是否加密索引区
        is_encrypt_index: bool,
        /// 加密器
        encryptor: Aes256CfbEncryptor,
        /// 元数据区校验器
        metadata_digest: HmacSha256Digest,
        /// 索引区校验器
        index_digest: HmacSha256Digest,
        /// 全局校验器
        global_digest: HmacSha256Digest,
        /// 当前文件在config.file_indexes中的索引
        current_file_idx: u64,
        /// 当前文件已读取偏移量
        current_file_read_offset: u64,
        /// 当前文件大小
        current_file_size: u64,
        /// 当前文件校验器
        current_file_digest: HmacSha256Digest,
        /// 当前文件对象
        current_file: Option<File>,
    },
}

impl Clone for ArchiveWriter {
    fn clone(&self) -> Self {
        Self::new_from(self).expect("ArchiveWriter::new_from should never fail on a valid instance")
    }
}

impl ArchiveWriter {
    /// 从配置创建无加密档案写入器
    pub fn new_no_encryption(
        comment: String,
        indexes: Vec<IndexItem>,
        total_data_size: u64
    ) -> Result<Self, XypsaError> {
        // 统计indexes中的文件
        let file_indexes: Vec<usize> = indexes
            .iter()
            .enumerate()
            .filter(|(_, item)| item.entity_type == EntityType::File)
            .map(|(index, _)| index)
            .collect();

        let config = Arc::new(ArchiveConfig {
            comment,
            indexes,
            file_indexes,
            total_data_size,
        });

        Ok(ArchiveWriter::NoEncryption {
            config,
            phase: GenerationPhase::Metadata,
            buffer: BytesMut::with_capacity(BUFFER_SIZE),
            offset: 0,
            metadata_digest: Sha256Digest::new()?,
            index_digest: Sha256Digest::new()?,
            global_digest: Sha256Digest::new()?,
            current_file_idx: 0,
            current_file_read_offset: 0,
            current_file_size: 0,
            current_file_digest: Sha256Digest::new()?,
            current_file: None,
        })
    }

    /// 从配置创建加密档案写入器
    pub fn new_encrypted(
        comment: String,
        cipher_key: [u8; 32],
        iv: [u8; 16],
        indexes: Vec<IndexItem>,
        total_data_size: u64,
        encrypt_index: bool
    ) -> Result<Self, XypsaError> {
        // 在创建 config 之前先借用 cipher_key 和 iv，创建加密器
        let encryptor = Aes256CfbEncryptor::new(&cipher_key, &iv)?;
        // 统计indexes中的文件
        let file_indexes: Vec<usize> = indexes
            .iter()
            .enumerate()
            .filter(|(_, item)| item.entity_type == EntityType::File)
            .map(|(index, _)| index)
            .collect();
        let config = Arc::new(EncryptionArchiveConfig {
            comment,
            iv,
            indexes,
            file_indexes,
            total_data_size,
        });

        Ok(ArchiveWriter::Encrypted {
            config,
            phase: GenerationPhase::Metadata,
            buffer: BytesMut::with_capacity(BUFFER_SIZE),
            offset: 0,
            is_encrypt_index: encrypt_index,
            encryptor,
            metadata_digest: HmacSha256Digest::new(&cipher_key)?,
            index_digest: HmacSha256Digest::new(&cipher_key)?,
            global_digest: HmacSha256Digest::new(&cipher_key)?,
            current_file_idx: 0,
            current_file_read_offset: 0,
            current_file_size: 0,
            current_file_digest: HmacSha256Digest::new(&cipher_key)?,
            current_file: None,
        })
    }

    /// 从其他写入器创建新的写入器
    ///
    /// 保证：从相同位置继续生成，生成相同的后续字节序列
    pub fn new_from(other: &Self) -> Result<Self, XypsaError> {
        match other {
            ArchiveWriter::NoEncryption {
                config,
                phase,
                buffer,
                offset,
                metadata_digest,
                index_digest,
                global_digest,
                current_file_idx,
                current_file_read_offset,
                current_file_size,
                current_file_digest,
                ..
            } => {
                let buffer_clone = if
                    *phase == GenerationPhase::FileData ||
                    *phase == GenerationPhase::FileHeader
                {
                    // 可以优化预留大小，只给32字节就足够了
                    let mut tmp = BytesMut::with_capacity(GLOBAL_CHECKSUM_SIZE as usize);
                    if buffer.len() > 0 {
                        tmp.extend(buffer);
                    }
                    tmp
                } else {
                    buffer.clone()
                };
                Ok(ArchiveWriter::NoEncryption {
                    config: config.clone(),
                    phase: *phase,
                    buffer: buffer_clone,
                    offset: *offset,
                    metadata_digest: metadata_digest.clone(),
                    index_digest: index_digest.clone(),
                    global_digest: global_digest.clone(),
                    current_file_idx: *current_file_idx,
                    current_file_read_offset: *current_file_read_offset,
                    current_file_size: *current_file_size,
                    current_file_digest: current_file_digest.clone(),
                    current_file: None,
                })
            }
            ArchiveWriter::Encrypted {
                config,
                phase,
                buffer,
                offset,
                is_encrypt_index,
                encryptor,
                metadata_digest,
                index_digest,
                global_digest,
                current_file_idx,
                current_file_read_offset,
                current_file_size,
                current_file_digest,
                ..
            } => {
                let buffer_clone = if
                    buffer.len() == 0 &&
                    (*phase == GenerationPhase::FileData || *phase == GenerationPhase::FileHeader)
                {
                    // 可以优化预留大小，只给32字节就足够了
                    let mut tmp = BytesMut::with_capacity(GLOBAL_CHECKSUM_SIZE as usize);
                    if buffer.len() > 0 {
                        tmp.extend(buffer);
                    }
                    tmp
                } else {
                    buffer.clone()
                };
                let encryptor_clone = Aes256CfbEncryptor::new_from(encryptor)?;
                Ok(ArchiveWriter::Encrypted {
                    config: config.clone(),
                    phase: *phase,
                    buffer: buffer_clone,
                    offset: *offset,
                    is_encrypt_index: *is_encrypt_index,
                    encryptor: encryptor_clone,
                    metadata_digest: metadata_digest.clone(),
                    index_digest: index_digest.clone(),
                    global_digest: global_digest.clone(),
                    current_file_idx: *current_file_idx,
                    current_file_read_offset: *current_file_read_offset,
                    current_file_size: *current_file_size,
                    current_file_digest: current_file_digest.clone(),
                    current_file: None,
                })
            }
        }
    }

    /// 获取档案总大小
    pub fn len(&self) -> u64 {
        match self {
            ArchiveWriter::NoEncryption { config, .. } => {
                compute_total_size(
                    EncryptionType::None,
                    &config.comment,
                    &config.indexes,
                    config.total_data_size
                )
            }
            ArchiveWriter::Encrypted { config, .. } => {
                compute_total_size(
                    EncryptionType::EncryptDataOnly,
                    &config.comment,
                    &config.indexes,
                    config.total_data_size
                )
            }
        }
    }

    /// 获取当前已经读出的字节数量
    pub fn offset(&self) -> u64 {
        match self {
            ArchiveWriter::NoEncryption { offset, .. } => *offset,
            ArchiveWriter::Encrypted { offset, .. } => *offset,
        }
    }

    /// 跳过到目标偏移量
    ///
    /// 只能向前跳过（快进），不能回退
    pub fn skip(&mut self, target_offset: u64) -> Result<(), XypsaError> {
        if target_offset < self.offset() {
            return Err(
                XypsaError::Io(
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "Cannot skip backwards")
                )
            );
        }
        if target_offset > self.len() {
            return Err(
                XypsaError::Io(
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "Cannot skip out of range"
                    )
                )
            );
        }

        // 消耗数据直到达到目标偏移量
        while self.offset() < target_offset {
            let buffer_size = std::cmp::min(BUFFER_SIZE, (target_offset - self.offset()) as usize);
            let mut buffer = vec![0u8; buffer_size];
            let read = self.read(&mut buffer)?;
            if read == 0 {
                return Err(XypsaError::OffsetOutOfRange(target_offset, self.offset()));
            }
        }

        Ok(())
    }
}

/// 计算档案总大小
fn compute_total_size(
    encrypt_type: EncryptionType,
    comment: &str,
    indexes: &[IndexItem],
    total_data_size: u64
) -> u64 {
    // 文件备注文本长度
    let comment_len = comment.len() as u64;
    // iv长度
    let iv_len = if encrypt_type.needs_iv() { IV_LENGTH as u64 } else { 0 };

    // 实体总个数
    let entity_count = indexes.len() as u64;
    // 文件实体个数
    let file_count = indexes
        .iter()
        .filter(|i| i.entity_type == EntityType::File)
        .count() as u64;
    // 实体名长度总和
    let name_total_len: u64 = indexes
        .iter()
        .map(|i| i.name.len() as u64)
        .sum();

    // 使用公式计算
    comment_len +
        iv_len +
        name_total_len +
        total_data_size +
        27 * entity_count +
        48 * file_count +
        127
}

impl Read for ArchiveWriter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut buf_off = 0;
        let mut buf_len = buf.len();
        loop {
            // 如果缓冲区有数据，先从缓冲区读取
            let buffer_empty = match self {
                ArchiveWriter::NoEncryption { buffer, .. } => buffer.is_empty(),
                ArchiveWriter::Encrypted { buffer, .. } => buffer.is_empty(),
            };

            if !buffer_empty {
                match self {
                    | ArchiveWriter::NoEncryption { buffer, offset, .. }
                    | ArchiveWriter::Encrypted { buffer, offset, .. } => {
                        let to_read = std::cmp::min(buf_len, buffer.len());
                        // 从 buffer 前面拷贝 to_read 字节到 buf
                        buf[buf_off..buf_off + to_read].copy_from_slice(&buffer[..to_read]);
                        // 然后 advance（丢弃已读部分）
                        buffer.advance(to_read);
                        // 添加偏移量
                        *offset += to_read as u64;
                        // 更新传入缓冲区的信息
                        buf_off += to_read;
                        buf_len -= to_read;
                    }
                }
                if buf_len == 0 {
                    // 传入的缓冲区已读完，需要返回
                    return Ok(buf_off);
                }
                // 继续填充
                continue;
            }

            // 缓冲区为空，需要先清理buffer的头部空洞
            match self {
                | ArchiveWriter::NoEncryption { buffer, .. }
                | ArchiveWriter::Encrypted { buffer, .. } => buffer.reserve(BUFFER_SIZE),
            }
            // 取buf剩余空间的可变引用
            let ext_buf = &mut buf[buf_off..];
            // 记录当前的偏移量
            let cur_offset = self.offset();
            // 填充更多数据，传入外部缓冲区用于0拷贝优化
            match self.fill_buffer(ext_buf) {
                Ok(()) => {
                    // 重新获取偏移量
                    let new_offset = self.offset();
                    if new_offset > cur_offset {
                        // 没有从buffer拷贝，但是偏移量增加了，说明进行了buf直写
                        // 因此这里需要累加buf_off，缩减buf_len
                        let to_read = (new_offset - cur_offset) as usize;
                        buf_off += to_read;
                        buf_len -= to_read;
                    }
                    // 如果 phase 为 Done，说明已经完成
                    let (is_done, buffer_empty) = match self {
                        | ArchiveWriter::NoEncryption { buffer, phase, .. }
                        | ArchiveWriter::Encrypted { buffer, phase, .. } =>
                            (*phase == GenerationPhase::Done, buffer.is_empty()),
                    };
                    if is_done && buffer_empty {
                        // 没有需要写出的数据，并且文件也全部生成完成了
                        // 哪怕缓冲区没消耗完，也得返回
                        return Ok(buf_off);
                    }
                }
                Err(e) => {
                    return Err(io::Error::new(io::ErrorKind::Other, e));
                }
            }
        }
    }
}

impl ArchiveWriter {
    /// 填充内部缓冲区
    /// ext_buf: 外部缓冲区引用，用于0拷贝优化（文件数据直接读到外部缓冲区）
    fn fill_buffer(&mut self, ext_buf: &mut [u8]) -> Result<(), XypsaError> {
        match self {
            ArchiveWriter::NoEncryption {
                config,
                phase,
                buffer,
                offset,
                metadata_digest,
                index_digest,
                global_digest,
                current_file_idx,
                current_file_read_offset,
                current_file_size,
                current_file_digest,
                current_file,
                ..
            } => {
                match *phase {
                    GenerationPhase::Metadata => {
                        // 生成元数据区
                        let metadata = Self::gen_metadata(
                            &config.comment,
                            &config.indexes,
                            &config.file_indexes,
                            config.total_data_size,
                            EncryptionType::None,
                            None,
                            metadata_digest,
                            global_digest
                        )?;

                        // 添加到缓冲区
                        buffer.extend_from_slice(&metadata);

                        // 进入下一阶段
                        *phase = GenerationPhase::Index;
                        Ok(())
                    }

                    GenerationPhase::Index => {
                        let index_bytes = Self::gen_index(
                            &config.indexes,
                            index_digest,
                            global_digest
                        )?;

                        // 将索引区数据添加到缓冲区
                        buffer.extend_from_slice(&index_bytes);

                        // 进入下一阶段
                        *phase = GenerationPhase::FileHeader;
                        Ok(())
                    }

                    GenerationPhase::FileHeader => {
                        *phase = Self::handle_file_header::<Sha256Digest, NotEncryptor>(
                            buffer,
                            &config.indexes,
                            &config.file_indexes,
                            *current_file_idx,
                            current_file,
                            current_file_size,
                            current_file_read_offset,
                            current_file_digest,
                            global_digest,
                            None
                        )?;
                        return Ok(());
                    }

                    GenerationPhase::FileData => {
                        let file_done = Self::handle_file_data::<Sha256Digest, NotEncryptor>(
                            buffer,
                            &config.indexes,
                            &config.file_indexes,
                            current_file_idx,
                            current_file,
                            current_file_size,
                            current_file_read_offset,
                            current_file_digest,
                            global_digest,
                            ext_buf,
                            offset,
                            None
                        )?;
                        if file_done {
                            *phase = GenerationPhase::FileHeader;
                        }
                        Ok(())
                    }

                    GenerationPhase::Done => Ok(()),
                }
            }
            ArchiveWriter::Encrypted {
                config,
                phase,
                buffer,
                offset,
                is_encrypt_index,
                encryptor,
                metadata_digest,
                index_digest,
                global_digest,
                current_file_idx,
                current_file_read_offset,
                current_file_size,
                current_file_digest,
                current_file,
                ..
            } => {
                match *phase {
                    GenerationPhase::Metadata => {
                        // 生成元数据区
                        let metadata = Self::gen_metadata(
                            &config.comment,
                            &config.indexes,
                            &config.file_indexes,
                            config.total_data_size,
                            if *is_encrypt_index {
                                EncryptionType::EncryptIndexAndData
                            } else {
                                EncryptionType::EncryptDataOnly
                            },
                            Some(&config.iv),
                            metadata_digest,
                            global_digest
                        )?;

                        // 添加到缓冲区
                        buffer.extend_from_slice(&metadata);

                        // 进入下一阶段
                        *phase = GenerationPhase::Index;
                        Ok(())
                    }

                    GenerationPhase::Index => {
                        let mut index_bytes = Self::gen_index(
                            &config.indexes,
                            index_digest,
                            global_digest
                        )?;

                        // 如果需要加密索引区
                        if *is_encrypt_index {
                            encryptor.update_inplace(&mut index_bytes)?;
                        }
                        // 将索引区数据添加到缓冲区
                        buffer.extend_from_slice(&index_bytes);

                        // 进入下一阶段
                        *phase = GenerationPhase::FileHeader;
                        Ok(())
                    }

                    GenerationPhase::FileHeader => {
                        *phase = Self::handle_file_header(
                            buffer,
                            &config.indexes,
                            &config.file_indexes,
                            *current_file_idx,
                            current_file,
                            current_file_size,
                            current_file_read_offset,
                            current_file_digest,
                            global_digest,
                            Some(encryptor)
                        )?;
                        return Ok(());
                    }

                    GenerationPhase::FileData => {
                        let file_done = Self::handle_file_data(
                            buffer,
                            &config.indexes,
                            &config.file_indexes,
                            current_file_idx,
                            current_file,
                            current_file_size,
                            current_file_read_offset,
                            current_file_digest,
                            global_digest,
                            ext_buf,
                            offset,
                            Some(encryptor)
                        )?;
                        if file_done {
                            *phase = GenerationPhase::FileHeader;
                        }
                        Ok(())
                    }
                    GenerationPhase::Done => Ok(()),
                }
            }
        }
    }

    #[inline]
    fn gen_metadata<T: XypsaDigest>(
        comment: &str,
        indexes: &[IndexItem],
        file_indexes: &Vec<usize>,
        total_data_size: u64,
        encrypt_type: EncryptionType,
        iv: Option<&[u8; IV_LENGTH]>,
        metadata_digest: &mut T,
        global_digest: &mut T
    ) -> Result<Vec<u8>, XypsaError> {
        // 生成元数据区
        let mut metadata = Vec::new();

        // 魔数
        metadata.extend_from_slice(MAGIC_NUMBER);

        // 版本
        metadata.extend_from_slice(&VERSION.to_be_bytes());

        // 加密类型
        metadata.push(encrypt_type.to_u8());

        // 文件备注文本长度
        metadata.extend_from_slice(&(comment.len() as u16).to_be_bytes());

        // 文件备注文本
        metadata.extend_from_slice(comment.as_bytes());

        // 索引区大小
        let mut index_area_size = 0;
        for item in indexes {
            index_area_size += item.serialized_size();
        }
        index_area_size += GLOBAL_CHECKSUM_SIZE as u64;
        metadata.extend_from_slice(&index_area_size.to_be_bytes());

        // 文件项总大小
        let file_item_area_size: u64 =
            /* ID+校验共40字节 */
            40u64 * (file_indexes.len() as u64) + total_data_size;
        metadata.extend_from_slice(&file_item_area_size.to_be_bytes());

        // IV
        match iv {
            Some(iv) => {
                metadata.extend_from_slice(iv);
            }
            None => {}
        }

        // 生成元数据区校验码
        metadata_digest.update(&metadata)?;
        let metadata_checksum = metadata_digest.finalize()?;
        metadata.extend_from_slice(&metadata_checksum);

        // 将元数据区数据添加到全局校验
        global_digest.update(&metadata)?;

        Ok(metadata)
    }

    #[inline]
    fn gen_index<T: XypsaDigest>(
        indexes: &Vec<IndexItem>,
        index_digest: &mut T,
        global_digest: &mut T
    ) -> Result<Vec<u8>, XypsaError> {
        // 生成索引区
        let mut index_bytes = Vec::new();
        for item in indexes {
            let item_bytes = item.to_bytes();
            index_digest.update(&item_bytes)?;
            index_bytes.extend_from_slice(&item_bytes);
        }
        // 添加索引区校验码
        let index_checksum = index_digest.finalize()?;
        index_bytes.extend_from_slice(&index_checksum);
        // 把索引区数据压入全局校验器
        global_digest.update(&index_bytes)?;
        Ok(index_bytes)
    }

    #[inline]
    // 返回需要跳转的状态
    fn handle_file_header<T: XypsaDigest, U: XypsaEncryptor>(
        buffer: &mut BytesMut,
        indexes: &Vec<IndexItem>,
        file_indexes: &Vec<usize>,
        current_file_idx: u64,
        current_file: &mut Option<File>,
        current_file_size: &mut u64,
        current_file_read_offset: &mut u64,
        current_file_digest: &mut T,
        global_digest: &mut T,
        encryptor: Option<&mut U>
    ) -> Result<GenerationPhase, XypsaError> {
        if current_file_idx >= (file_indexes.len() as u64) {
            // 所有文件处理完毕，添加全局校验码
            let mut global_checksum = global_digest.finalize()?;
            // 处理压入缓冲区前的加密问题
            match encryptor {
                Some(encryptor) => {
                    encryptor.update_inplace(&mut global_checksum)?;
                }
                None => {}
            }
            // 压入缓冲区
            buffer.extend_from_slice(&global_checksum);
            // 生成完成
            return Ok(GenerationPhase::Done);
        }

        let i = file_indexes[current_file_idx as usize];
        let current_index = &indexes[i];

        // 序列化实体ID
        let mut entity_id = current_index.id.to_be_bytes();

        // 更新文件校验码
        current_file_digest.update(&entity_id)?;

        // 更新全局校验码
        global_digest.update(&entity_id)?;

        // 处理压入缓冲区前的加密问题
        match encryptor {
            Some(encryptor) => {
                encryptor.update_inplace(&mut entity_id)?;
            }
            None => {}
        }
        // 压入缓冲区
        buffer.extend_from_slice(&entity_id);

        // 预先打开文件
        *current_file = Some(File::open(&current_index.path)?);
        *current_file_size = current_index.size.unwrap_or(0);
        *current_file_read_offset = 0;

        // 进入文件数据阶段
        Ok(GenerationPhase::FileData)
    }

    #[inline]
    // 返回 (是否应跳到FileHeader, 读取的字节数)
    fn handle_file_data<T: XypsaDigest, U: XypsaEncryptor>(
        buffer: &mut BytesMut,
        indexes: &Vec<IndexItem>,
        file_indexes: &Vec<usize>,
        current_file_idx: &mut u64,
        current_file: &mut Option<File>,
        current_file_size: &mut u64,
        current_file_read_offset: &mut u64,
        current_file_digest: &mut T,
        global_digest: &mut T,
        ext_buf: &mut [u8],
        offset: &mut u64,
        encryptor: Option<&mut U>
    ) -> Result<bool, XypsaError> {
        // 先获取文件对象
        let file = match current_file {
            Some(file) => file,
            None => {
                // 需要重新打开文件
                let i = file_indexes[*current_file_idx as usize];
                let current_index = &indexes[i];
                let mut file = File::open(&current_index.path)?;
                // 必须seek，因为当前对象可能是new_from其它对象，偏移量可能不为0
                file.seek(SeekFrom::Start(*current_file_read_offset))?;
                *current_file = Some(file);
                *current_file_size = current_index.size.unwrap_or(0);
                current_file.as_mut().unwrap()
            }
        };

        // 确定目标缓冲区
        if ext_buf.len() == 0 {
            // 外部缓冲区满了，使用内部缓冲区
            let spare = buffer.spare_capacity_mut();
            if spare.is_empty() {
                // 内部缓冲区也满了，直接退出
                return Ok(false);
            }
            let spare_bytes = unsafe {
                std::slice::from_raw_parts_mut(spare.as_mut_ptr() as *mut u8, spare.len())
            };
            let read = file.read(spare_bytes)?;
            if read > 0 {
                // 正常完成了读取
                unsafe {
                    buffer.advance_mut(read);
                }
                // 取后缀的切片
                let start_idx = buffer.len() - read;
                let file_data = &mut buffer[start_idx..];
                // 更新文件校验码
                current_file_digest.update(file_data)?;
                // 更新全局校验码
                global_digest.update(file_data)?;
                // 如果有加密器，则对数据进行原地加密
                if let Some(encryptor) = encryptor {
                    encryptor.update_inplace(file_data)?;
                }
                // 加偏移量记录
                *current_file_read_offset += read as u64;
                return Ok(false);
            }
        } else {
            // 可以直接读取到外部缓冲区
            let read = file.read(ext_buf)?;
            if read > 0 {
                // 只取有效部分
                let file_data = &mut ext_buf[..read];

                // 更新文件校验码和全局校验码
                current_file_digest.update(file_data)?;
                global_digest.update(file_data)?;

                // 处理加密问题（原地加密）
                if let Some(encryptor) = encryptor {
                    encryptor.update_inplace(file_data)?;
                }
                // 加偏移量记录
                *current_file_read_offset += read as u64;
                // 因为缺少buffer读出的过程，所以需要手动添加offset
                // 否则read()会误以为没有读出数据
                *offset += read as u64;
                return Ok(false);
            }
        }
        // 文件内容为空，执行通用的校验码压缓冲区逻辑
        let mut file_checksum = current_file_digest.finalize()?;
        // 文件校验码也需要参与计算全局校验码
        global_digest.update(&file_checksum)?;
        // 处理加密问题（原地加密）
        if let Some(encryptor) = encryptor {
            encryptor.update_inplace(&mut file_checksum)?;
        }
        // 需要压入缓冲区
        buffer.extend_from_slice(&file_checksum);
        // 关闭文件，为读下一个文件做准备
        *current_file = None;
        *current_file_read_offset = 0;
        *current_file_idx += 1;
        Ok(true)
    }
}

/// 档案构建器
pub struct ArchiveBuilder {
    encrypt_type: EncryptionType,
    password: Option<String>,
    comment: String,
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    iv: Option<[u8; IV_LENGTH]>,
}

impl ArchiveBuilder {
    /// 创建新的构建器
    pub fn new(encrypt_type: EncryptionType, password: Option<&str>) -> Self {
        let password = password.map(|s| s.to_string());

        // 如果密码为空或为 None，强制使用无加密
        let encrypt_type = match &password {
            Some(p) if !p.is_empty() => encrypt_type,
            _ => EncryptionType::None,
        };

        Self {
            encrypt_type,
            password,
            comment: String::new(),
            files: Vec::new(),
            dirs: Vec::new(),
            iv: None,
        }
    }

    /// 添加文件
    pub fn add_file(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.files.push(path.as_ref().to_path_buf());
        self
    }

    /// 添加目录（递归扫描）
    pub fn add_dir(&mut self, path: impl AsRef<Path>) -> &mut Self {
        self.dirs.push(path.as_ref().to_path_buf());
        self
    }

    /// 设置文件备注
    pub fn comment(&mut self, comment: &str) -> &mut Self {
        self.comment = comment.to_string();
        self
    }

    /// 设置IV
    ///
    /// 仅限测试使用, 生产环境请勿使用！
    pub fn set_iv(&mut self, iv: &[u8; IV_LENGTH]) -> &mut Self {
        self.iv = Some(iv.clone());
        self
    }

    /// 构建 ArchiveWriter
    pub fn build(&mut self) -> Result<ArchiveWriter, XypsaError> {
        // 扫描目录，收集所有索引项
        let mut indexes = Vec::new();
        let mut total_data_size = 0u64;

        // 添加单独的文件
        for file_path in &self.files {
            let item = IndexItem::from_path(file_path, (indexes.len() as u64) + 1, 0)?;
            if let Some(size) = item.size {
                total_data_size += size;
            }
            indexes.push(item);
        }

        // 扫描目录（递归）
        for dir_path in &self.dirs {
            let id = (indexes.len() as u64) + 1;
            let item = IndexItem::from_path(dir_path, id, 0)?;
            indexes.push(item);
            self.scan_directory(dir_path, id, &mut indexes, &mut total_data_size)?;
        }

        match self.encrypt_type {
            EncryptionType::None => {
                ArchiveWriter::new_no_encryption(self.comment.clone(), indexes, total_data_size)
            }
            EncryptionType::EncryptDataOnly | EncryptionType::EncryptIndexAndData => {
                // 从密码生成密钥（使用 SHA256）
                let password = self.password.as_ref().expect("Password should be set");
                let mut hasher = Sha256Digest::new()?;
                hasher.update(password.as_bytes())?;
                let key = hasher.finalize()?;

                // 选取IV
                let iv = match self.iv {
                    Some(iv) => { iv }
                    None => {
                        // 生成随机IV
                        let mut iv = [0u8; IV_LENGTH];
                        rand::rng().fill_bytes(&mut iv);
                        iv
                    }
                };

                let encrypt_index = self.encrypt_type == EncryptionType::EncryptIndexAndData;
                ArchiveWriter::new_encrypted(
                    self.comment.clone(),
                    key,
                    iv,
                    indexes,
                    total_data_size,
                    encrypt_index
                )
            }
        }
    }

    /// 递归扫描目录
    fn scan_directory(
        &self,
        dir: &PathBuf,
        parent_id: u64,
        indexes: &mut Vec<IndexItem>,
        total_data_size: &mut u64
    ) -> Result<(), XypsaError> {
        let entries = std::fs::read_dir(dir)?;

        for entry in entries {
            let entry = entry?;
            let path = entry.path();

            let item = IndexItem::from_path(&path, (indexes.len() as u64) + 1, parent_id)?;
            if let Some(size) = item.size {
                *total_data_size += size;
            }
            indexes.push(item.clone());

            if entry.file_type()?.is_dir() {
                self.scan_directory(&path, item.id, indexes, total_data_size)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{ self, File };
    use std::io::{ Cursor, Read, Write };
    use std::path::Path;

    use lazy_static::lazy_static;
    use std::sync::Mutex;

    use filetime::{ set_file_times, FileTime };

    use super::{ ArchiveBuilder, ArchiveWriter, EncryptionType };

    lazy_static! {
        static ref TEST_FOLDER_LOCK: Mutex<()> = Mutex::new(());
    }

    fn check_and_create_test_folder() {
        let _guard = TEST_FOLDER_LOCK.lock().unwrap();

        let base_dir = Path::new("./test/test_folder");
        if base_dir.exists() {
            return;
        }

        // 创建根目录 ./test/test_folder
        fs::create_dir_all(base_dir).unwrap();

        // 创建 ./test/test_folder/test A测 {'a+ aa'}试.txt
        let file1_path = base_dir.join("test A测 {'a+ aa'}试.txt");
        let mut file1 = File::create(&file1_path).unwrap();
        let content = "测试".repeat(4000);
        file1.write_all(content.as_bytes()).unwrap();

        // 创建 ./test/test_folder/test.txt （作为目录）
        let dir2_path = base_dir.join("test.txt");
        fs::create_dir_all(&dir2_path).unwrap();

        // 创建 ./test/test_folder/test.txt/空文件.txt
        let file3_path = dir2_path.join("空文件.txt");
        File::create(&file3_path).unwrap(); // 空内容

        // 创建 ./test/test_folder/test.txt/空文件夹
        let empty_dir_path = dir2_path.join("空文件夹");
        fs::create_dir_all(&empty_dir_path).unwrap();

        // 修改时间逆序设置
        set_mtime(&empty_dir_path, 1768567894); // 空文件夹
        set_mtime(&file3_path, 1768567893); // 空文件.txt
        set_mtime(&dir2_path, 1768567892); // test.txt
        set_mtime(&file1_path, 1768567891); // test A测 {'a+ aa'}试.txt
        set_mtime(base_dir, 1768567890); // test_folder
    }

    fn set_mtime<P: AsRef<Path>>(path: P, unix_seconds: u64) {
        let ft = FileTime::from_unix_time(unix_seconds as i64, 0);
        set_file_times(path, ft, ft).unwrap();
    }

    #[test]
    fn test_no_encryption() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let mut writer = builder.build().unwrap();
        // 预测大小
        let len1 = writer.len();
        assert!(len1 == 24428);
        // 读取内容
        let mut output_bytes: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let copied = std::io::copy(&mut writer, &mut output_bytes).unwrap();
        // 实际读出的大小必须和预测的大小一致
        assert_eq!(len1, copied);
        // 偏移量必须正确
        assert_eq!(writer.offset(), len1);
        // 和标准文件比对
        let expected_bytes = std::fs::read("./test/t1.xypsa").unwrap();
        assert_eq!(expected_bytes, output_bytes.into_inner());
    }

    #[test]
    fn test_encryption() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(EncryptionType::EncryptDataOnly, Some("password"));
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer = builder.build().unwrap();
        // 预测大小
        let len1 = writer.len();
        assert!(len1 == 24444);
        // 读取内容
        let mut output_bytes: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let copied = std::io::copy(&mut writer, &mut output_bytes).unwrap();
        // 实际读出的大小必须和预测的大小一致
        assert_eq!(len1, copied);
        // 偏移量必须正确
        assert_eq!(writer.offset(), len1);
        // 和标准文件比对
        let expected_bytes = std::fs::read("./test/t2.xypsa").unwrap();
        assert_eq!(expected_bytes, output_bytes.into_inner());
    }

    #[test]
    fn test_encrypt_index_and_data() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(
            EncryptionType::EncryptIndexAndData,
            Some("password")
        );
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer = builder.build().unwrap();
        // 预测大小
        let len1 = writer.len();
        assert!(len1 == 24444);
        // 读取内容
        let mut output_bytes: Cursor<Vec<u8>> = Cursor::new(Vec::new());
        let copied = std::io::copy(&mut writer, &mut output_bytes).unwrap();
        // 实际读出的大小必须和预测的大小一致
        assert_eq!(len1, copied);
        // 偏移量必须正确
        assert_eq!(writer.offset(), len1);
        // 和标准文件比对
        let expected_bytes = std::fs::read("./test/t3.xypsa").unwrap();
        assert_eq!(expected_bytes, output_bytes.into_inner());
    }

    #[test]
    fn test_new_from_no_encryption() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(EncryptionType::None, None);
        builder.add_dir("./test/test_folder");
        let mut writer = builder.build().unwrap();
        // 先读取前 1000 字节
        let mut output1 = Vec::new();
        let mut take_reader = writer.by_ref().take(1000);
        std::io::copy(&mut take_reader, &mut output1).unwrap();
        // 记录原始偏移量
        let offset_after_read = writer.offset();
        assert!(output1.len() == 1000);
        assert!(offset_after_read == 1000);
        // 从该位置创建新的写入器
        let mut writer2 = ArchiveWriter::new_from(&writer).unwrap();
        // 校验大小
        assert!(offset_after_read == writer2.offset());
        // 继续从原始写入器读取剩余内容
        let mut output_remaining = Vec::new();
        std::io::copy(&mut writer, &mut output_remaining).unwrap();
        // 从新写入器读取完剩下的内容
        let mut output2 = Vec::new();
        std::io::copy(&mut writer2, &mut output2).unwrap();
        // 对比是否一样
        assert_eq!(output_remaining, output2);
        // 拼接验证
        let mut output_from_new = Vec::new();
        output_from_new.extend_from_slice(&output1);
        output_from_new.extend_from_slice(&output2);
        // 重新生成完整内容
        let mut builder3 = ArchiveBuilder::new(EncryptionType::None, None);
        builder3.add_dir("./test/test_folder");
        let mut writer3 = builder3.build().unwrap();
        let mut output_full = Vec::new();
        std::io::copy(&mut writer3, &mut output_full).unwrap();
        // 验证 new_from 写入器生成的内容与完整归档一致
        assert_eq!(output_full, output_from_new);
    }

    #[test]
    fn test_new_from_encrypted() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(EncryptionType::EncryptDataOnly, Some("password"));
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer = builder.build().unwrap();
        // 先读取前 1000 字节
        let mut output1 = Vec::new();
        let mut take_reader = writer.by_ref().take(1000);
        std::io::copy(&mut take_reader, &mut output1).unwrap();
        // 记录原始偏移量
        let offset_after_read = writer.offset();
        assert!(output1.len() == 1000);
        assert!(offset_after_read == 1000);
        // 从该位置创建新的写入器
        let mut writer2 = ArchiveWriter::new_from(&writer).unwrap();
        // 校验大小
        assert!(offset_after_read == writer2.offset());
        // 继续从原始写入器读取剩余内容
        let mut output_remaining = Vec::new();
        std::io::copy(&mut writer, &mut output_remaining).unwrap();
        // 从新写入器读取完剩下的内容
        let mut output2 = Vec::new();
        std::io::copy(&mut writer2, &mut output2).unwrap();
        // 对比是否一样
        assert_eq!(output_remaining, output2);
        // 拼接验证
        let mut output_from_new = Vec::new();
        output_from_new.extend_from_slice(&output1);
        output_from_new.extend_from_slice(&output2);
        // 重新生成完整内容
        let mut builder3 = ArchiveBuilder::new(EncryptionType::EncryptDataOnly, Some("password"));
        builder3.add_dir("./test/test_folder");
        builder3.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer3 = builder3.build().unwrap();
        let mut output_full = Vec::new();
        std::io::copy(&mut writer3, &mut output_full).unwrap();
        // 验证 new_from 写入器生成的内容与完整归档一致
        assert_eq!(output_full, output_from_new);
    }

    #[test]
    fn test_new_from_encrypt_index_and_data() {
        // 初始化测试目录
        check_and_create_test_folder();
        // 构造归档器对象
        let mut builder = ArchiveBuilder::new(
            EncryptionType::EncryptIndexAndData,
            Some("password")
        );
        builder.add_dir("./test/test_folder");
        builder.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer = builder.build().unwrap();
        // 先读取前 1000 字节
        let mut output1 = Vec::new();
        let mut take_reader = writer.by_ref().take(1000);
        std::io::copy(&mut take_reader, &mut output1).unwrap();
        // 记录原始偏移量
        let offset_after_read = writer.offset();
        assert!(output1.len() == 1000);
        assert!(offset_after_read == 1000);
        // 从该位置创建新的写入器
        let mut writer2 = ArchiveWriter::new_from(&writer).unwrap();
        // 校验大小
        assert!(offset_after_read == writer2.offset());
        // 继续从原始写入器读取剩余内容
        let mut output_remaining = Vec::new();
        std::io::copy(&mut writer, &mut output_remaining).unwrap();
        // 从新写入器读取完剩下的内容
        let mut output2 = Vec::new();
        std::io::copy(&mut writer2, &mut output2).unwrap();
        // 对比是否一样
        assert_eq!(output_remaining, output2);
        // 拼接验证
        let mut output_from_new = Vec::new();
        output_from_new.extend_from_slice(&output1);
        output_from_new.extend_from_slice(&output2);
        // 重新生成完整内容
        let mut builder3 = ArchiveBuilder::new(
            EncryptionType::EncryptIndexAndData,
            Some("password")
        );
        builder3.add_dir("./test/test_folder");
        builder3.set_iv(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let mut writer3 = builder3.build().unwrap();
        let mut output_full = Vec::new();
        std::io::copy(&mut writer3, &mut output_full).unwrap();
        // 验证 new_from 写入器生成的内容与完整归档一致
        assert_eq!(output_full, output_from_new);
    }
}
