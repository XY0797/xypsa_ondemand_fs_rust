/// XYPSA 归档器常量定义

/// 魔数 "xyar" 的 ASCII 字节
pub const MAGIC_NUMBER: &[u8; 4] = b"xyar";

/// 当前版本号
pub const VERSION: u64 = 1;

/// 元数据区固定部分大小（不含文件备注文本和 IV）
/// 4(魔数) + 8(版本) + 1(加密类型) + 2(备注文本长度) + 8(索引区大小) + 8(文件项总大小) + 32(校验码) = 63
pub const METADATA_FIXED_SIZE: u64 = 63;

/// 索引项固定部分大小（不含实体名和文件大小）
/// 8(实体ID) + 8(父ID) + 1(类型) + 8(修改时间) + 2(名称长度) = 27
pub const INDEX_ITEM_FIXED_SIZE: u64 = 27;

/// 文件项固定部分大小（不含文件数据）
/// 8(实体ID) + 32(校验码) = 40
pub const FILE_ITEM_FIXED_SIZE: u64 = 40;

/// 全局校验码大小
pub const GLOBAL_CHECKSUM_SIZE: u8 = 32;

/// IV 长度（AES-256-CFB128）
pub const IV_LENGTH: usize = 16;

/// AES-256 密钥长度
pub const AES_KEY_LENGTH: usize = 32;

/// 缓冲区默认大小
pub const BUFFER_SIZE: usize = 8192;
