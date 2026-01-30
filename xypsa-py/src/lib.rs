use pyo3::types::{ PyModule, PyModuleMethods };
use pyo3::*;
use pyo3_stub_gen::define_stub_info_gatherer;
use pyo3_stub_gen::derive::gen_stub_pyclass;
use pyo3_stub_gen_derive::gen_stub_pymethods;
use std::path::PathBuf;

use xypsa_core::archive_writer::{ ArchiveBuilder, EncryptionType };
use xypsa_core::random_access_reader::RandomAccessReader;

/// XYpsa 归档生成器
///
/// 用于构建 xypsa 归档并提供随机访问读取功能。
#[gen_stub_pyclass]
#[pyclass(module = "xypsa", name = "XYpsaGenerator")]
pub struct XYpsaGenerator {
    #[pyo3(get)]
    /// 输出文件名
    pub filename: String,
    /// 加密类型
    encryption_type: u8,
    /// 密码
    password: Option<String>,
    /// 文件备注文本
    comment: String,
    /// 待添加的文件列表
    files: Vec<PathBuf>,
    /// 待添加的目录列表
    dirs: Vec<PathBuf>,
    /// 初始化后的 RandomAccessReader（可选）
    reader: Option<RandomAccessReader>,
    #[pyo3(get)]
    #[pyo3(set)]
    /// 用于设置分配多少个索引对象，一个对象约15-20KB
    pub index_count: u64,
    #[pyo3(get)]
    #[pyo3(set)]
    /// 用于设置缓存的最大容量，一个缓存占用约20-25KB
    pub cache_size: usize,
    #[pyo3(get)]
    /// 是否已初始化
    pub initialized: bool,
    #[pyo3(get)]
    /// 分卷大小（字节），None 表示不分卷
    pub split_size: Option<u64>,
    #[pyo3(get)]
    /// 最后一个分卷的大小，None 表示不分卷
    pub last_split_size: Option<u64>,
    #[pyo3(get)]
    /// 分卷总数，None 表示不分卷
    pub split_count: Option<u64>,
}

#[gen_stub_pymethods]
#[pymethods]
impl XYpsaGenerator {
    /// 创建新的生成器
    ///
    /// # 参数
    ///
    /// * `filename` - 输出归档文件名
    /// * `encryption_type` - 加密类型（0=不加密，1=加密数据，2=加密索引和数据）
    /// * `password` - 密码（无加密时可为 None 或空字符串）
    #[new]
    pub fn new(filename: String, encryption_type: u8, password: Option<String>) -> Self {
        let encryption_type = if password.as_ref().map_or(true, |p| p.is_empty()) {
            // 如果密码为空，使用无加密
            0
        } else {
            encryption_type
        };

        Self {
            filename,
            encryption_type,
            password,
            comment: String::new(),
            files: Vec::new(),
            dirs: Vec::new(),
            reader: None,
            index_count: 50,
            cache_size: 20,
            initialized: false,
            split_size: None,
            last_split_size: None,
            split_count: None,
        }
    }

    /// 获取归档总大小
    fn __len__(&self) -> usize {
        self.reader.as_ref().map_or(0, |r| r.len() as usize)
    }

    /// 添加单个文件
    ///
    /// # 参数
    ///
    /// * `file_path` - 文件路径
    fn add_file(&mut self, file_path: String) {
        self.files.push(PathBuf::from(file_path));
    }

    /// 添加目录（递归扫描）
    ///
    /// # 参数
    ///
    /// * `dir_path` - 目录路径
    fn add_dir(&mut self, dir_path: String) {
        self.dirs.push(PathBuf::from(dir_path));
    }

    /// 设置文件备注文本
    ///
    /// # 参数
    ///
    /// * `comment` - 备注文本
    fn set_comment(&mut self, comment: String) {
        self.comment = comment;
    }

    /// 初始化
    ///
    /// 此方法会完成初始化，包括编织索引，会读取一遍所有的文件生成一次，是一个耗时操作。
    ///
    /// # 参数
    ///
    /// * `split_size` - 分卷大小（每个分卷的最大字节数）
    ///
    /// # 错误
    ///
    /// 如果文件不存在、无法读取或加密参数无效
    pub fn init(&mut self, split_size: u64, py: Python<'_>) -> PyResult<()> {
        // 创建构建器
        let mut builder = ArchiveBuilder::new(
            match self.encryption_type {
                0 => EncryptionType::None,
                1 => EncryptionType::EncryptDataOnly,
                2 => EncryptionType::EncryptIndexAndData,
                _ => {
                    return Err(
                        pyo3::exceptions::PyValueError::new_err(
                            "Invalid encryption_type. Must be 0, 1, or 2."
                        )
                    );
                }
            },
            self.password.as_deref()
        );

        // 添加文件
        for file in &self.files {
            builder.add_file(file);
        }

        // 添加目录
        for dir in &self.dirs {
            builder.add_dir(dir);
        }

        // 设置备注
        if !self.comment.is_empty() {
            builder.comment(&self.comment);
        }

        // 释放GIL锁
        py.detach(move || {
            // 构建归档
            let writer = builder
                .build()
                .map_err(|e| {
                    pyo3::exceptions::PyIOError::new_err(format!("Failed to build archive: {}", e))
                })?;

            // 创建随机访问读取器
            let reader = RandomAccessReader::new(writer, self.index_count, self.cache_size).map_err(
                |e| {
                    pyo3::exceptions::PyIOError::new_err(format!("Failed to create reader: {}", e))
                }
            )?;

            self.reader = Some(reader);

            // 处理分卷
            let total_size = self.reader.as_ref().unwrap().len();
            if split_size == 0 || total_size <= (split_size as u64) {
                // 不需要分卷
                self.split_size = None;
                self.last_split_size = None;
                self.split_count = None;
            } else {
                // 计算分卷信息
                self.split_size = Some(split_size);
                if total_size % split_size == 0 {
                    self.split_count = Some(total_size / split_size);
                    self.last_split_size = Some(split_size);
                } else {
                    self.split_count = Some(total_size / split_size + 1);
                    self.last_split_size = Some(total_size % split_size);
                }
            }

            self.initialized = true;
            Ok(())
        })
    }

    /// 读取指定偏移和长度的数据
    ///
    /// # 参数
    ///
    /// * `offset` - 目标偏移量
    /// * `length` - 要读取的字节数
    ///
    /// # 返回
    ///
    /// 读取的数据字节数组
    ///
    /// # 错误
    ///
    /// 如果偏移超出范围或读取失败
    pub fn read_chunk(
        &mut self,
        offset: usize,
        length: usize,
        py: Python<'_>
    ) -> PyResult<Vec<u8>> {
        py.detach(move || {
            let reader = self.reader
                .as_mut()
                .ok_or_else(|| {
                    pyo3::exceptions::PyRuntimeError::new_err(
                        "Archive not initialized. Call init() first."
                    )
                })?;

            reader
                .read_chunk(offset as u64, length as u64)
                .map_err(|e| {
                    pyo3::exceptions::PyIOError::new_err(format!("Failed to read chunk: {}", e))
                })
        })
    }

    /// 读取分卷的指定块数据
    ///
    /// 用于读取分卷归档中的数据。自动将 `index * split_size + offset` 转换为绝对偏移。
    ///
    /// # 参数
    ///
    /// * `index` - 分卷索引（从 0 开始）
    /// * `offset` - 分卷内的偏移量
    /// * `length` - 要读取的字节数
    ///
    /// # 返回
    ///
    /// 读取的数据字节数组
    ///
    /// # 错误
    ///
    /// 如果计算后的 offset 超出范围或读取失败
    pub fn read_split_chunk(
        &mut self,
        index: usize,
        offset: usize,
        length: usize,
        py: Python<'_>
    ) -> PyResult<Vec<u8>> {
        py.detach(move || {
            let split_size = self.split_size.ok_or_else(|| {
                pyo3::exceptions::PyRuntimeError::new_err(
                    "Split not initialized. Call init() with split_size > 0 first."
                )
            })?;

            // 检查 index 是否超出范围
            let split_count = self.split_count.ok_or_else(|| {
                pyo3::exceptions::PyRuntimeError::new_err(
                    "Split not initialized. Call init() with split_size > 0 first."
                )
            })?;

            if index >= (split_count as usize) {
                return Err(pyo3::exceptions::PyValueError::new_err("split index out of range"));
            }

            let reader = self.reader
                .as_mut()
                .ok_or_else(|| {
                    pyo3::exceptions::PyRuntimeError::new_err(
                        "Archive not initialized. Call init() first."
                    )
                })?;

            reader
                .read_split_chunk(index, split_size, offset as u64, length as u64)
                .map_err(|e| {
                    pyo3::exceptions::PyIOError::new_err(
                        format!("Failed to read split chunk: {}", e)
                    )
                })
        })
    }
}

/// Python 模块定义
#[pymodule(gil_used = false)]
fn xypsa(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<XYpsaGenerator>()?;
    Ok(())
}

define_stub_info_gatherer!(stub_info);
