use openssl::hash::{ Hasher, MessageDigest };

use super::XypsaError;

/// 统一的摘要计算接口，用于SHA256和HMAC-SHA256
pub trait XypsaDigest: Clone {
    fn update(&mut self, data: &[u8]) -> Result<(), XypsaError>;
    fn finalize(&mut self) -> Result<[u8; 32], XypsaError>;
}

/// SHA256 摘要实现
#[derive(Clone)]
pub struct Sha256Digest {
    hasher: Hasher,
}

impl Sha256Digest {
    pub fn new() -> Result<Self, XypsaError> {
        Ok(Self {
            hasher: Hasher::new(MessageDigest::sha256())?,
        })
    }
}

impl Default for Sha256Digest {
    fn default() -> Self {
        Self::new().unwrap()
    }
}

impl XypsaDigest for Sha256Digest {
    fn update(&mut self, data: &[u8]) -> Result<(), XypsaError> {
        Ok(self.hasher.update(data)?)
    }

    /// 完成摘要计算
    ///
    /// 返回最终的摘要结果
    ///
    /// 如果在调用本方法后继续调用update，会自动重新初始化
    fn finalize(&mut self) -> Result<[u8; 32], XypsaError> {
        let result = self.hasher.finish()?;
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&result);
        Ok(arr)
    }
}

/// HMAC-SHA256 摘要实现
/// 使用 Sha256Digest 手动实现 HMAC 算法，支持增量更新
#[derive(Clone)]
pub struct HmacSha256Digest {
    key: Vec<u8>,
    inner: Sha256Digest,
    is_finalized: bool,
}

impl HmacSha256Digest {
    pub fn new(key: &[u8]) -> Result<Self, XypsaError> {
        // 处理密钥长度
        let mut key = if key.len() > 64 {
            let mut hasher = Sha256Digest::new()?;
            hasher.update(key)?;
            hasher.finalize()?.to_vec()
        } else {
            key.to_vec()
        };
        key.shrink_to_fit();

        // 创建 inner
        let mut inner = Sha256Digest::new()?;
        // 初始化 inner
        Self::init(&key, &mut inner)?;

        // 返回构造好的对象
        Ok(Self { key, inner, is_finalized: false })
    }

    fn init(key: &Vec<u8>, inner: &mut Sha256Digest) -> Result<(), XypsaError> {
        // 计算 key_padded
        let mut key_padded = key.clone();
        if key_padded.len() < 64 {
            key_padded.resize(64, 0x00);
        }
        let ipad: Vec<u8> = key_padded
            .iter()
            .map(|b| b ^ 0x36)
            .collect();
        inner.update(&ipad)
    }
}

impl XypsaDigest for HmacSha256Digest {
    fn update(&mut self, data: &[u8]) -> Result<(), XypsaError> {
        // 检查是否已经完成
        if self.is_finalized {
            // 必须重新初始化，否则计算结果会是错误的
            Self::init(&self.key, &mut self.inner)?;
            self.is_finalized = false;
        }
        self.inner.update(data)
    }

    /// 完成摘要计算
    ///
    /// 返回最终的摘要结果
    ///
    /// 如果在调用本方法后继续调用update，会自动重新初始化
    fn finalize(&mut self) -> Result<[u8; 32], XypsaError> {
        // 检查是否已经完成
        if self.is_finalized {
            Self::init(&self.key, &mut self.inner)?;
            self.is_finalized = false;
        }
        // 完成 inner 得到 intermediate
        let intermediate = self.inner.finalize()?;
        self.is_finalized = true;

        // 计算 key_padded
        let mut key_padded = self.key.clone();
        if key_padded.len() < 64 {
            key_padded.resize(64, 0x00);
        }

        // 计算 opad 并完成 outer
        let opad: Vec<u8> = key_padded
            .iter()
            .map(|b| b ^ 0x5c)
            .collect();

        let mut outer = Sha256Digest::new()?;
        outer.update(&opad)?;
        outer.update(&intermediate)?;
        outer.finalize()
    }
}

#[cfg(test)]
mod tests {
    use super::{ HmacSha256Digest, Sha256Digest, XypsaDigest };

    fn bytes_to_hex(data: &[u8]) -> String {
        data.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    }

    #[test]
    fn test_sha256() {
        let test_input = "测试".as_bytes();
        let expected_sha256 = "6aa8f49cc992dfd75a114269ed26de0ad6d4e7d7a70d9c8afb3d7a57a88a73ed";

        let mut sha256 = Sha256Digest::new().unwrap();
        sha256.update(test_input).unwrap();
        let sha256_result = sha256.finalize().unwrap();
        let sha256_hex = bytes_to_hex(&sha256_result);

        assert_eq!(sha256_hex, expected_sha256);
    }

    #[test]
    fn test_hmac_sha256() {
        let test_input = "测试".as_bytes();
        let test_key = b"abc";
        let expected_hmac = "101af6cd3a918b80591f01f0d180925743da8a725d9a9ae312f97f2cc3623b36";

        let mut hmac = HmacSha256Digest::new(test_key).unwrap();
        hmac.update(test_input).unwrap();
        let hmac_result = hmac.finalize().unwrap();
        let hmac_hex = bytes_to_hex(&hmac_result);

        assert_eq!(hmac_hex, expected_hmac);
    }

    #[test]
    fn test_sha256_clone() {
        let mut sha256_a = Sha256Digest::new().unwrap();
        sha256_a.update(b"Hello").unwrap();
        let mut sha256_clone = sha256_a.clone();
        sha256_a.update(b" World").unwrap();
        let result_a = sha256_a.finalize().unwrap();

        sha256_clone.update(b" World").unwrap();
        let result_clone = sha256_clone.finalize().unwrap();

        let hex_a = bytes_to_hex(&result_a);
        let hex_clone = bytes_to_hex(&result_clone);
        assert_eq!(hex_a, hex_clone);
    }

    #[test]
    fn test_hmac_sha256_clone() {
        let test_input = "测试".as_bytes();
        let test_key = b"abc";
        let expected_hmac = "101af6cd3a918b80591f01f0d180925743da8a725d9a9ae312f97f2cc3623b36";

        let mut hmac = HmacSha256Digest::new(test_key).unwrap();
        hmac.update(&test_input[..2]).unwrap();
        let mut hmac_clone = hmac.clone();
        hmac.update(&test_input[2..]).unwrap();
        let result = hmac.finalize().unwrap();

        hmac_clone.update(&test_input[2..]).unwrap();
        let result_clone = hmac_clone.finalize().unwrap();

        let hex = bytes_to_hex(&result);
        let hex_clone = bytes_to_hex(&result_clone);
        assert_eq!(hex, expected_hmac);
        assert_eq!(hex_clone, expected_hmac);

        // 测试继续update的计算结果是否正确
        hmac.update(&test_input).unwrap();
        let result_continue = hmac.finalize().unwrap();
        let hex_continue = bytes_to_hex(&result_continue);
        assert_eq!(hex_continue, expected_hmac);
    }
}
