use openssl::{ cipher_ctx::{ CipherCtx, CipherCtxRef }, symm::{ Cipher } };

use super::XypsaError;

/// 流式加密器接口
pub trait XypsaEncryptor {
    /// 加密数据到输出缓冲区
    ///
    /// # 参数
    /// - `data`: 输入数据
    /// - `output`: 输出缓冲区，至少需要 data.len() 的空间
    ///
    /// # 返回
    /// 写入输出缓冲区的字节数
    fn update(&mut self, data: &[u8], output: &mut [u8]) -> Result<usize, XypsaError>;

    /// 原地加密数据
    ///
    /// 对于流密码，输入和输出可以是同一个缓冲区，实现原地加密。
    ///
    /// # 参数
    /// - `data`: 输入/输出数据缓冲区，会被原地加密
    ///
    /// # 返回
    /// 是否成功
    fn update_inplace(&mut self, data: &mut [u8]) -> Result<(), XypsaError>;

    /// 完成加密
    ///
    /// # 返回
    /// 是否成功
    fn finalize(&mut self) -> Result<(), XypsaError>;

    fn new_from(other: &Self) -> Result<Self, XypsaError> where Self: Sized;

    /// 获取块大小（用于预分配输出缓冲区）
    fn block_size(&self) -> usize;
}

/// AES-256-CFB 加密器实现
pub struct Aes256CfbEncryptor {
    ctx: CipherCtx,
    block_size: usize,
}

impl Aes256CfbEncryptor {
    pub fn new(key: &[u8; 32], iv: &[u8; 16]) -> Result<Self, XypsaError> {
        let cipher = Cipher::aes_256_cfb128();
        let mut ctx = CipherCtx::new()?;
        let f = CipherCtxRef::encrypt_init;

        f(&mut ctx, Some(unsafe { &*(cipher.as_ptr() as *mut _) }), None, None)?;

        ctx.set_key_length(key.len())?;

        if let (iv, Some(iv_len)) = (iv, cipher.iv_len()) {
            if iv.len() != iv_len {
                ctx.set_iv_length(iv.len())?;
            }
        }

        f(&mut ctx, None, Some(key), Some(iv))?;

        let block_size = cipher.block_size();

        Ok(Self { ctx, block_size })
    }
}

impl XypsaEncryptor for Aes256CfbEncryptor {
    fn new_from(other: &Self) -> Result<Self, XypsaError> {
        let mut ctx = CipherCtx::new()?;
        ctx.copy(&other.ctx)?;
        Ok(Self { ctx, block_size: other.block_size })
    }

    fn update(&mut self, data: &[u8], output: &mut [u8]) -> Result<usize, XypsaError> {
        let count = self.ctx.cipher_update(data, Some(output))?;
        if count != data.len() {
            return Err(XypsaError::StreamEncryptionFailed("Cipher update inplace failed"));
        }
        Ok(count)
    }

    fn update_inplace(&mut self, data: &mut [u8]) -> Result<(), XypsaError> {
        // CFB 是流密码，支持原地加密
        let count = self.ctx.cipher_update_inplace(data, data.len())?;
        if count != data.len() {
            return Err(XypsaError::StreamEncryptionFailed("Cipher update inplace failed"));
        }
        Ok(())
    }

    fn finalize(&mut self) -> Result<(), XypsaError> {
        let mut dummy = [0u8];
        let count = self.ctx.cipher_final(&mut dummy)?;
        if count != 0 {
            return Err(XypsaError::StreamEncryptionFailed("Cipher finalize failed"));
        }
        Ok(())
    }

    fn block_size(&self) -> usize {
        self.block_size
    }
}

/// 异或加密器（用于测试）
pub struct XorEncryptor(u8);

impl XorEncryptor {
    pub fn new(val: u8) -> Self {
        Self(val)
    }
}

impl XypsaEncryptor for XorEncryptor {
    fn new_from(other: &Self) -> Result<Self, XypsaError> {
        Ok(Self(other.0))
    }

    fn update(&mut self, data: &[u8], output: &mut [u8]) -> Result<usize, XypsaError> {
        for (i, byte) in data.iter().enumerate() {
            output[i] = *byte ^ self.0;
        }
        Ok(data.len())
    }

    fn update_inplace(&mut self, data: &mut [u8]) -> Result<(), XypsaError> {
        for byte in data.iter_mut() {
            *byte ^= self.0;
        }
        Ok(())
    }

    fn finalize(&mut self) -> Result<(), XypsaError> {
        Ok(())
    }

    fn block_size(&self) -> usize {
        0
    }
}

/// 不加密的占位加密器
pub struct NotEncryptor();

impl NotEncryptor {
    pub fn new() -> Self {
        Self()
    }
}

impl XypsaEncryptor for NotEncryptor {
    fn new_from(_: &Self) -> Result<Self, XypsaError> {
        Ok(Self())
    }

    fn update(&mut self, data: &[u8], output: &mut [u8]) -> Result<usize, XypsaError> {
        output[..data.len()].copy_from_slice(data);
        Ok(data.len())
    }

    fn update_inplace(&mut self, _: &mut [u8]) -> Result<(), XypsaError> {
        Ok(())
    }

    fn finalize(&mut self) -> Result<(), XypsaError> {
        Ok(())
    }

    fn block_size(&self) -> usize {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::{ Aes256CfbEncryptor, XypsaEncryptor, XorEncryptor };

    fn bytes_to_hex(data: &[u8]) -> String {
        data.iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    }

    #[test]
    fn test_aes256_cfb_encrypt() {
        let test_input = "测试".as_bytes();
        let aes_key = b"12345678901234567890123456789012";
        let aes_iv = b"1234567890123456";
        let expected_encrypted = "2994c3ea067f";

        let mut encryptor = Aes256CfbEncryptor::new(aes_key, aes_iv).unwrap();
        let block_size = encryptor.block_size();
        let mut output = vec![0u8; test_input.len() + block_size];
        let len = encryptor.update(test_input, &mut output).unwrap();
        output.truncate(len);
        encryptor.finalize().unwrap();

        let encrypted_hex = bytes_to_hex(&output);

        assert_eq!(encrypted_hex, expected_encrypted);
    }

    #[test]
    fn test_aes256_cfb_encrypt_inplace() {
        let test_input = "测试".as_bytes();
        let aes_key = b"12345678901234567890123456789012";
        let aes_iv = b"1234567890123456";
        let expected_encrypted = "2994c3ea067f";

        let mut encryptor = Aes256CfbEncryptor::new(aes_key, aes_iv).unwrap();
        let mut output = Vec::from(test_input);
        encryptor.update_inplace(&mut output).unwrap();
        encryptor.finalize().unwrap();

        let encrypted_hex = bytes_to_hex(&output);

        assert_eq!(encrypted_hex, expected_encrypted);
    }

    #[test]
    fn test_aes256_cfb_copy() {
        let test_input = "测试".as_bytes();
        let aes_key = b"12345678901234567890123456789012";
        let aes_iv = b"1234567890123456";
        let expected_encrypted = "2994c3ea067f";

        let mut encryptor = Aes256CfbEncryptor::new(aes_key, aes_iv).unwrap();
        let block_size = encryptor.block_size();

        // 先加密前2字节
        let mut full_encrypted1 = vec![0u8; 2 + block_size];
        let len1 = encryptor.update(&test_input[..2], &mut full_encrypted1).unwrap();
        full_encrypted1.truncate(len1);

        // 复制加密器
        let mut encryptor2 = Aes256CfbEncryptor::new_from(&encryptor).unwrap();
        // 存储复制品加密器的后续加密结果
        let mut full_encrypted2 = full_encrypted1.clone();

        // 让加密器1加密完剩下的字节
        let mut remaining1 = vec![0u8; test_input[2..].len() + block_size];
        let len_rem1 = encryptor.update(&test_input[2..], &mut remaining1).unwrap();
        remaining1.truncate(len_rem1);
        full_encrypted1.extend(remaining1);
        encryptor.finalize().unwrap();

        // 让复制品加密器也加密完剩下的字节
        let mut remaining2 = vec![0u8; test_input[2..].len() + block_size];
        let len_rem2 = encryptor2.update(&test_input[2..], &mut remaining2).unwrap();
        remaining2.truncate(len_rem2);
        full_encrypted2.extend(remaining2);
        encryptor2.finalize().unwrap();

        // 比对加密结果是否正确
        let encrypted_hex1 = bytes_to_hex(&full_encrypted1);
        let encrypted_hex2 = bytes_to_hex(&full_encrypted2);
        assert_eq!(encrypted_hex1, expected_encrypted);
        assert_eq!(encrypted_hex2, expected_encrypted);
    }

    #[test]
    fn test_xor_encrypt() {
        let test_input = "测试".as_bytes();
        let xor_key = 0xaa;
        // 加密
        let mut encryptor = XorEncryptor::new(xor_key);
        let mut encrypted = vec![0u8; test_input.len()];
        encryptor.update(test_input, &mut encrypted).unwrap();
        encryptor.finalize().unwrap();

        assert_ne!(&encrypted, test_input);
        assert_eq!(test_input.len(), encrypted.len());
        // 再加密一次以解密
        let mut decryptor = XorEncryptor::new(xor_key);
        decryptor.update_inplace(&mut encrypted).unwrap();
        decryptor.finalize().unwrap();
        assert_eq!(&encrypted, test_input);
    }
}
