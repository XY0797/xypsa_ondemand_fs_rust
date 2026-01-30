use std::path::PathBuf;

use super::XypsaError;

/// 实体类型
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntityType {
    /// 文件
    File = 0,
    /// 文件夹
    Directory = 1,
}

impl EntityType {
    /// 从 u8 值转换为 EntityType
    pub fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(EntityType::File),
            1 => Some(EntityType::Directory),
            _ => None,
        }
    }

    /// 转换为 u8 值
    pub fn to_u8(self) -> u8 {
        self as u8
    }
}

/// 索引项
///
/// 表示归档中的一个文件或文件夹实体
#[derive(Debug, Clone)]
pub struct IndexItem {
    /// 实体 ID，从 1 开始递增
    pub id: u64,
    /// 父实体 ID，根目录为 0
    pub parent_id: u64,
    /// 实体类型
    pub entity_type: EntityType,
    /// 修改时间（单位：100ns）
    pub modify_time: u64,
    /// 实体名（UTF-8 编码）
    pub name: String,
    /// 文件大小（仅文件类型有值）
    pub size: Option<u64>,
    /// 文件在文件系统中的真实路径
    pub path: PathBuf,
}

impl IndexItem {
    /// 创建新的文件索引项
    pub fn new_file<S: Into<String>>(
        id: u64,
        parent_id: u64,
        name: S,
        size: u64,
        modify_time: u64,
        path: PathBuf
    ) -> Self {
        Self {
            id,
            parent_id,
            entity_type: EntityType::File,
            name: name.into(),
            size: Some(size),
            modify_time,
            path,
        }
    }

    /// 创建新的文件夹索引项
    pub fn new_directory<S: Into<String>>(
        id: u64,
        parent_id: u64,
        name: S,
        modify_time: u64,
        path: PathBuf
    ) -> Self {
        Self {
            id,
            parent_id,
            entity_type: EntityType::Directory,
            name: name.into(),
            size: None,
            modify_time,
            path,
        }
    }

    /// 获取实体名的 UTF-8 字节长度
    pub fn name_len(&self) -> u16 {
        self.name.len() as u16
    }

    /// 获取索引项序列化后的大小（不含校验码）
    pub fn serialized_size(&self) -> u64 {
        // 固定部分 27 字节 + 实体名长度 + 可能有的文件大小字段
        crate::constants::INDEX_ITEM_FIXED_SIZE +
            (self.name.len() as u64) +
            (if self.entity_type == EntityType::File {
                8 // 额外需要文件大小字段
            } else {
                0 // 无文件大小字段
            })
    }

    /// 序列化到字节向量
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // 实体 ID (u64, 大端)
        bytes.extend_from_slice(&self.id.to_be_bytes());

        // 父实体 ID (u64, 大端)
        bytes.extend_from_slice(&self.parent_id.to_be_bytes());

        // 实体类型 (u8)
        bytes.push(self.entity_type.to_u8());

        // 修改时间 (u64, 大端)
        bytes.extend_from_slice(&self.modify_time.to_be_bytes());

        // 实体名长度 (u16, 大端)
        bytes.extend_from_slice(&self.name_len().to_be_bytes());

        // 实体名 (UTF-8)
        bytes.extend_from_slice(self.name.as_bytes());

        // 文件大小（仅文件类型）
        if let Some(size) = self.size {
            bytes.extend_from_slice(&size.to_be_bytes());
        }

        bytes
    }

    /// 从路径创建索引项
    ///
    /// 注意：此方法仅用于根级文件或文件夹，不处理嵌套情况
    pub fn from_path(path: &PathBuf, id: u64, parent_id: u64) -> Result<Self, XypsaError> {
        let metadata = std::fs::metadata(path)?;

        // 修改时间转换为 100ns 单位
        // 确保是相对于Unix纪元的时间
        let modify_time = (metadata.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos() /
            100u128) as u64;

        if metadata.is_dir() {
            let directory_name = path
                .file_name()
                .ok_or_else(|| XypsaError::InvalidUtf8("Invalid directory name"))?
                .to_str()
                .ok_or_else(|| XypsaError::InvalidUtf8("Invalid UTF-8 in directory name"))?
                .to_string();
            // 判断name在utf8情况下的字节长度是否超出u16范围
            if directory_name.len() > (std::u16::MAX as usize) {
                return Err(XypsaError::FileNameTooLong(directory_name));
            }
            Ok(
                IndexItem::new_directory(
                    id,
                    parent_id,
                    directory_name,
                    modify_time,
                    path.to_path_buf()
                )
            )
        } else {
            let file_name = path
                .file_name()
                .ok_or_else(|| XypsaError::InvalidUtf8("Invalid file name"))?
                .to_str()
                .ok_or_else(|| XypsaError::InvalidUtf8("Invalid UTF-8 in file name"))?
                .to_string();
            // 判断name在utf8情况下的字节长度是否超出u16范围
            if file_name.len() > (std::u16::MAX as usize) {
                return Err(XypsaError::FileNameTooLong(file_name));
            }
            Ok(
                IndexItem::new_file(
                    id,
                    parent_id,
                    file_name,
                    metadata.len(),
                    modify_time,
                    path.to_path_buf()
                )
            )
        }
    }
}
