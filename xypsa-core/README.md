# XYpsa格式说明

归档文件格式：xypsa

```imhex-pattern-language
#pragma author XY0797
#pragma description XY predictable size archive
```

# 文件后缀名解释

xy：作者名字
ps：可预测大小(predictable size)
a：归档文件(archive)

# 特性

- 支持在归档前预测文件最终大小，支持流式归档和流式还原
- 支持 AES256-CFB128+HMAC-SHA256 对文件做加密和完整性保护：
- 一个归档文件只有一个密码，密码 UTF-8 编码后取 SHA256 即为 AES 和 HMAC 使用的密钥
- 可以只对文件内容加密，也可连同目录结构一起加密
- 加密文件可以检测文件是否被篡改

# 数据结构

## 定义

1. 大端字节序保存数据
2. u8 - 8 位大端字节序无符号整数
3. u16 - 16 位大端字节序无符号整数
4. u - 64 位大端字节序无符号整数

文件和目录结构的表示法：文件/文件夹视为[实体]，实体都有一个 ID[u]和父 ID[u]

xypsa 数据结构：[元数据区] [索引区] [文件数据区]

元数据记录整个文件的类型信息和特殊信息

索引区记录目录结构和实体属性

## 元数据区

1. 魔数[4 字节] - 值为`xyar`的 ACSII 码
2. 版本[u] - 值为整数 1
3. 加密类型[u8] - 0:不加密,1:只加密文件数据区内容,2:加密`索引区`和`文件数据区`的所有内容
4. 文件备注文本长度[u16]
5. 文件备注文本[UTF-8 文本]
6. 索引区大小[u]
7. 文件项总大小[u]（文件数据区大小去除掉全局校验码的长度）
8. iv[16 字节] - **只有加密类型为`只加密文件数据区内容`和`加密 索引区 和 文件数据区 的所有内容`时才有这个属性**
9. 元数据区校验码[32 字节]（从元数据区第一个字节到它所在位置的前一个字节） - 如果加密类型是`不加密`，这里就是`SHA256`，否则为`MAC消息认证码`

```imhex-pattern-language
struct Metadata {
    // 魔数
    char magicNumber[4];
    // 版本
    be u64 version;
    // 加密类型
    be u8 encryptionType;
    // 文件备注文本长度
    be u16 commentTextLength;
    // 文件备注文本
    char commentText[commentTextLength];
    // 索引区大小
    be u64 indexSize;
    // 文件项总大小
    be u64 dataItemsSize;
    // 初始化向量
    if (encryptionType == 1 || encryptionType == 2) {
        u8 iv[16];
    }
    // 元数据区校验码
    char metadataCheckCode[32];
};
Metadata metadata @ 0x00;
if (metadata.encryptionType == 1 || metadata.encryptionType == 2) {
   return;
}
```

## 索引区

1. [索引项,...,索引项]
2. 索引区校验码[32 字节]（从索引区第一个字节到它所在位置的前一个字节） - 如果加密类型是`不加密`，这里就是`SHA256`，否则为`MAC消息认证码`

### 索引项

1. 实体 ID[u] - 唯一标识一个实体，从 1 开始递增
2. 实体父 ID[u] - 指向父实体的 ID，如果是根目录，父 ID 为 0
3. 实体类型[u8] - 0:文件,1:文件夹
4. 修改时间[u] - unix 时间戳，但是单位为 100ns
5. 实体名长度[u16]
6. 实体名[UTF-8 文本]
7. 文件大小[u] - **只有文件才有这个属性**

```imhex-pattern-language
struct IndexItem {
    // 实体 ID
    be u64 id;
    // 实体父 ID
    be u64 parentId;
    // 实体类型 - 0:文件,1:文件夹
    be u8 type;
    // 修改时间
    be u64 modifyTime;
    // 实体名长度
    be u16 nameLength;
    // 实体名
    char name[nameLength];
    // 文件大小
    if (type == 0) {
        be u64 size;
    }
};
u64 indexItemStartAddress = sizeof(metadata);
u64 indexItemEndAddress = sizeof(metadata) + metadata.indexSize - 32;
IndexItem indexItems[while($ != indexItemEndAddress)] @ indexItemStartAddress;
u8 indexCheckCode[32] @ indexItemEndAddress;
```

## 文件数据区

1. [文件项,...,文件项] - 索引区中`实体类型`为文件的实体按 ID 顺序排列
2. [全局校验码] - 从 xypsa 文件的第一个字节开始，一直到文件数据区的最后一个字节（它所在位置的前一个字节），计算的校验码。如果加密类型是`不加密`，这里就是`SHA256`，否则为`MAC消息认证码`。如果开启了加密，本校验码也需要加密后才能写入文件！

### 文件项

1. 实体 ID[u]
2. 文件数据[字节集]
3. `实体 ID+文件数据`校验码[32 字节] - 如果加密类型是`不加密`，这里就是`SHA256`，否则为`MAC消息认证码`

```imhex-pattern-language
import std.core;
fn getFileItemSize(u64 id) {
   u64 len = std::core::member_count(indexItems);
   for (u64 i = 0, i < len, i += 1) {
       if (indexItems[i].id == id && indexItems[i].type == 0) {
           return indexItems[i].size;
       }
   }
   return 0;
};
struct FileItem {
    // 实体 ID
    be u64 id;
    // 文件数据
    char data[getFileItemSize(id)];
    // 实体 ID+文件数据校验码
    char checkCode[32];
};
u64 fileItemStartAddress = sizeof(metadata) + metadata.indexSize;
u64 fileItemEndAddress = fileItemStartAddress + metadata.dataItemsSize;
FileItem fileItems[while($ != fileItemEndAddress)] @ fileItemStartAddress;
u8 globalCheckCode[32] @ fileItemEndAddress;
```

# 加密方法

- 如果加密类型为`不加密`，那么正常处理数据
- 如果加密类型为`只加密文件数据区内容`，那么`文件数据区`的数据在写入文件前过一遍 AES256-CFB 算法加密
- 如果加密类型为`加密 索引区 和 文件数据区 的所有内容`，那么`索引区`和`文件数据区`的数据在写入文件前过一遍 AES256-CFB 算法加密

> 整个数据处理流程，加密位于最后一层，校验位于倒数第二层。也就是得到数据后先计算校验码，最后加密。因此无需考虑校验的到底是加密前还是加密后的数据！层级设计导致了校验器无法察觉加密的存在！

# 解密方法

- 如果加密类型为`不加密`，那么正常处理数据
- 如果加密类型为`只加密文件数据区内容`，那么读取`文件数据区`前向用户询问密码，读取`文件数据区`时过一遍 AES256-CFB 算法解密再解析
- 如果加密类型为`加密 索引区 和 文件数据区 的所有内容`，那么打开归档文件时向用户询问密码，读取`索引区`和`文件数据区`时过一遍 AES256-CFB 算法解密再解析

> 因为加密方法的特性，解档带加密的区域时必须先解密才能读取数据，计算校验码也必须是用解密后的数据计算。

# 预测文件大小的方法

需要得到的信息：

1. `文件备注文本长度`：utf-8 编码后的字节长度
2. `iv长度`：如果加密类型为不加密则取 0，否则取 16
3. `实体个数`（实体有文件和文件夹两种类型，这里的个数包含了所有类型的实体）
4. `文件实体个数`（类型为文件的实体个数）
5. `实体名长度总和`：utf-8 编码后的字节长度
6. `文件实体的文件大小总和`（生成的索引项有记录）

各个分段的大小：

- 元数据区：$4+8+2+\bold{文件备注文本长度}+8+8+1+\bold{iv长度}+32$
- 索引区：$(8+8+1+8+2) \times \bold{实体个数}+\bold{实体名长度总和}+8 \times \bold{文件实体个数}+32$
- 文件数据区：$(8+32) \times \bold{文件实体个数}+\bold{文件实体的文件大小总和}+32$

要得到文件的总大小只需要把各个分段大小加起来即可：

```
文件的总大小=文件备注文本长度+iv长度+实体名长度总和+文件实体的文件大小总和+27*实体个数+48*文件实体个数+127
```
