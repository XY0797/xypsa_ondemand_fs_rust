# 项目说明

本项目是xypsa文件格式归档器的Rust语言实现。

`/src/main.rs`是一个命令行工具，可以打包xypsa文件。

`/xypsa-core`下是xypsa的具体实现。

`/xypsa-py`下则封装了一个可随机读写xypsa文件的`XYpsaGenerator`。

它随机读写的原理是：在`init`时预先扫描一遍整个xypsa文件，按照用户传入的数量构建索引(一个索引项15~20KB左右)。后续随机读取时，直接从最近的索引开始skip到对应的位置，然后生成指定的length字节。

# 核心库

## 开发方法

直接打开`xypsa-core`目录，当成独立项目开始开发即可。

如果不想单独打开，也可以直接开发，代码检查一样使用`cargo check`，但是要用下面的命令运行测试：

```
cargo test -p xypsa-core
```

运行测试时要注意：

如果项目刚刚从git上拉取完成，必须先单独运行一次`archive_writer.rs`的测试，由它生成测试文件夹。

否则`random_access_reader.rs`会因为缺少测试文件夹而无法通过测试。

# Python包

## 开发方法

和核心库类似，不过不需要单独打开对应的目录，因为项目结构比较简单

要检查就运行：

```
cargo check -p xypsa-py
```

如果要打包的话，就运行：

```
cargo run -p xypsa-py --bin stub_gen
uvx -p 3.12 maturin build --release -m xypsa-py/Cargo.toml
```

在`target\wheels`目录下会生成`whl`文件，兼容Python 3.10以上

如果安装到的目标项目使用的是`uv`做包管理器，那么一定要注意版本号递增问题，否则会绕开包文件直接复用`uv`的缓存。

如果不想递增版本号，也可以去`.venv`自己手动删除旧版本，解压新版本的包进去。

# 许可证

本程序遵循 [GPL-3.0-only](https://opensource.org/license/gpl-3-0/)许可证。

本程序仅供学习研究使用，严禁用于商业用途！

> 注意：由于 GPL 协议的强约束性，如果您将本项目的代码用于您的商业项目，会导致您商业项目的所有代码被迫全部以相同协议开源

本项目许可证的具体内容详见项目根目录下的 LICENSE 文件

您也可访问[GNU 的网站](https://www.gnu.org/licenses/)获取更多有关 GPL 许可证以及自由软件运动的相关信息
