# PaperCrypt：Lin et al. (2024) 直接加密路径复现

[English README](README.md) · [复现说明](docs/REPRODUCTION_NOTES.md) · [随附论文 PDF](docs/paper/lin-et-al-2024.pdf)

PaperCrypt 是对以下论文中“直接 RGB 图像加密”路径的可执行、研究用途复现：

> Yiting Lin、Zhiyu Xie、Tingting Chen、Xiyuan Cheng、Heping Wen，*Image privacy protection scheme based on high-quality reconstruction DCT compression and nonlinear dynamics*，*Expert Systems with Applications*，257 (2024)，124891。DOI：[10.1016/j.eswa.2024.124891](https://doi.org/10.1016/j.eswa.2024.124891)

本项目面向希望阅读、复现和评估论文混沌图像加密阶段的开发者与研究人员。它不是论文作者原始 MATLAB 代码，也不是可直接用于生产环境的密码系统。

## 项目范围

当前实现接收 RGB uint8 图像，并按如下流程处理：

1. 对明文像素计算 SHA-256，并生成 6 个重叠干扰量（论文第 2.1 节，式 (10)-(12)）。
2. 使用两组二维 Logistic-Sine 耦合映射（2D-LSCM）生成混沌序列（式 (1)、式 (13)）。
3. 根据行列奇偶性执行 Rubik 风格循环移位（第 2.7 节，式 (39)-(43)）。
4. 使用正序或反序混沌序列执行 XOR 掩码（式 (44)-(47)）。
5. 使用可逆 2x2 滤波扩散递推进行扩散（第 2.8 节，式 (48)-(53)）。

~~~mermaid
flowchart LR
    P[RGB uint8 明文] --> H[SHA-256 干扰量]
    H --> S[2D-LSCM S1/S2/S3]
    P --> R[Rubik 移位与 XOR]
    S --> R
    R --> F[2x2 滤波扩散]
    F --> C[无损 RGB 密文]
    H --> M[JSON 侧车：摘要、尺寸、配置]
~~~

论文中另一条压缩路径，即 RGB 转 YCbCr、4:2:0 采样、8x8 DCT、量化、DC/AC 系数提取、DPCM、Zig-zag 扫描、RLE、熵编码和压缩矩阵重构，未在本仓库实现。论文没有给出足以负责任地实现二进制级兼容所需的全部序列化细节，因此项目不会以猜测方式补全该路径。具体边界请阅读 [复现说明](docs/REPRODUCTION_NOTES.md)。

## 论文对应关系与复现约定

| 论文内容 | 仓库状态 | 对应模块 |
| --- | --- | --- |
| 第 1.1 节、式 (1)：2D-LSCM | 已实现 | core.py |
| 第 2.1 节、式 (10)-(13)：哈希干扰与序列 | 已实现 | core.py |
| 第 2.7 节、式 (39)-(47)：Rubik 置乱与 XOR | 已实现 | core.py |
| 第 2.8 节、式 (48)-(53)：滤波扩散 | 已实现 | core.py |
| 第 3.2 节：熵、NPCR/UACI、相邻像素相关性 | 已实现为评估工具 | metrics.py |
| 第 2.2-2.6 节：压缩和重构 | 有意未实现 | 不伪造兼容性 |

论文中存在若干决定可执行实现但未明确规定的细节。本项目将这些选择集中到 ReproductionProfile，并写入密文侧车文件：

- 2D-LSCM 标量化：默认使用 x 分量，可通过 --component y 改用 y 分量。
- 实数转字节：使用 floor(abs(sample) * 10^14) mod 256。
- 96 位滤波密钥：将 32 个尾部样本分别映射为 3 位数，再合成为 3 个 32 位整数。
- Rubik 方向：偶校验对应左移/上移，奇校验对应右移/下移。
- Iteration_max：论文没有给出统一数值，默认值为 1，可通过 --iterations 设置。
- 滤波边界：对缺失的上、左、左上因果邻域采用固定零贡献。
- 明文哈希序列化：哈希连续 RGB 像素字节，不受 PNG/JPEG 容器元数据影响。

这些约定保证本实现确定、可逆、可测试，但在论文作者确认缺失细节之前，不应宣称与未公开实现逐比特完全一致。

## 环境要求与安装

- Python 3.10 或更高版本。
- NumPy 1.24 或更高版本。
- Pillow 10 或更高版本。
- 运行测试时需要 Pytest 8 或更高版本。

克隆仓库并安装：

~~~bash
git clone https://github.com/Lucky-YitingLin/Image-privacy-protection-scheme-based-on-high-quality-reconstruction-DCT-compression-and-ND.git
cd Image-privacy-protection-scheme-based-on-high-quality-reconstruction-DCT-compression-and-ND
python -m venv .venv
# Windows PowerShell：.venv\Scripts\Activate.ps1
# macOS/Linux：      source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
~~~

开发与测试安装：

~~~bash
python -m pip install -e ".[test]"
python -m pytest -q
~~~

## 命令行使用

### 1. 生成并妥善保存密钥

~~~bash
papercrypt generate-key -o key.json
~~~

key.json 中的 6 个浮点数是密钥材料，应私密保存且不要提交到仓库。默认 .gitignore 已忽略常用文件名 key.json。

### 2. 加密无损 RGB 图像

~~~bash
papercrypt encrypt input.png artifacts/cipher.png --key-file key.json
~~~

命令会产生：

~~~text
artifacts/cipher.png
artifacts/cipher.png.json
~~~

侧车文件包含明文 SHA-256、图像尺寸和复现配置，不包含 6 个密钥值。密文输出必须使用无损扩展名：.png、.bmp、.tif 或 .tiff。JPEG 会改变加密像素值，因此会被程序拒绝。

### 3. 解密并验证结果

~~~bash
papercrypt decrypt artifacts/cipher.png artifacts/restored.png --key-file key.json
~~~

默认会校验恢复图像的像素摘要。密钥错误、密文损坏或侧车配置不匹配时，程序会报错而不是静默输出错误图像。--no-verify 仅用于研究中有意检查失败输出的诊断场景。

### 4. 使用不同复现配置

~~~bash
papercrypt encrypt input.png artifacts/cipher-y.png \
  --key-file key.json --component y --iterations 3 --chaos-scale 100000000000000
~~~

配置会写入 cipher-y.png.json，因此解密时无需再次传入迭代次数或分量参数。

### 5. 计算密码分析统计量

~~~bash
papercrypt analyze artifacts/cipher.png
papercrypt analyze artifacts/cipher.png --samples 3000 --seed 0
~~~

输出包含每个 RGB 通道的信息熵，以及水平、垂直、对角线、反对角线方向的相邻像素相关性。要计算 NPCR/UACI，请提供尺寸相同的对比图像。差分攻击实验中，对比图像应当是“只改动一个明文像素后重新加密”得到的另一张密文：

~~~bash
papercrypt analyze artifacts/cipher-a.png --reference artifacts/cipher-b.png
~~~

输出以 RGB 三通道百分比给出 NPCR/UACI；项目不会将明文与其密文的直接比较错误标注为 NPCR/UACI 实验。

## Python API

~~~python
import numpy as np
from PIL import Image

from papercrypt import KeyMaterial, ReproductionProfile, decrypt_array, encrypt_array

plain = np.asarray(Image.open("input.png").convert("RGB"), dtype=np.uint8)
key = KeyMaterial(
    0.73123456789012,
    0.21765432109876,
    0.39876543210987,
    0.61345678901234,
    0.18765432101234,
    0.28765432101234,
)

cipher, metadata = encrypt_array(plain, key, ReproductionProfile(iterations=1))
restored = decrypt_array(cipher, key, metadata)
assert np.array_equal(plain, restored)
~~~

文件场景可使用 encrypt_file 和 decrypt_file；它们会将 Pillow 输入转换为 RGB、创建输出目录、写入侧车文件，并强制使用无损输出格式。lscm_2d、hash_interference、generate_sequences、rubik_permute_channel、filter_diffuse_channel 及对应逆函数、评估函数也作为公共 API 导出，便于实验调用。

## 统计评估 API

~~~python
from papercrypt import channel_entropy, differential_statistics, image_statistics

entropy = channel_entropy(cipher)  # RGB 三通道 Shannon 熵，单位 bit
report = image_statistics(cipher)  # 熵与四个方向的相关性
delta = differential_statistics(cipher_a, cipher_b)  # NPCR/UACI 百分比
~~~

统计公式遵循论文第 3.2 节。对于尺寸过小或像素完全恒定的图像，相关系数在数学上可能未定义；JSON 输出会以 null 表示。

## 项目结构

~~~text
docs/
  paper/lin-et-al-2024.pdf       # 仓库随附论文
  REPRODUCTION_NOTES.md          # 论文映射与明确的复现假设
src/papercrypt/
  core.py                        # 密钥调度、2D-LSCM、置乱、扩散、文件 API
  metrics.py                     # 熵、NPCR、UACI、相关性评估
  cli.py                         # papercrypt 命令行接口
  __init__.py                    # 公共 API 与版本号
  __main__.py                    # python -m papercrypt 入口
tests/
  test_core.py                   # 轮回、元数据、文件行为测试
  test_metrics.py                # 统计指标测试
~~~

论文中使用的 USC-SIPI 图像数据集不随本仓库分发。请从原始渠道获取测试图像，并在重新分发前核对其使用条款。

## 安全、许可证与引用

本项目用于学术复现和密码分析实验，不能替代 AES-GCM、ChaCha20-Poly1305 等标准化认证加密方案。对于相同密钥、明文像素和配置，该构造的输出是确定性的；它没有标准 AEAD 认证标签，侧车摘要也不是经过认证的完整性机制。若要保护生产数据，必须先进行独立、专业的安全审查。

仓库代码和文档采用 [Apache License 2.0](LICENSE)。本实现的许可证本身不能替代对专利、论文、数据集和第三方图像权利的审查；商业使用或再分发前请自行确认适用权利与合规要求。

如在研究中使用本实现，请引用原始论文；完整条目也已写入 [CITATION.cff](CITATION.cff)：

~~~text
Y. Lin, Z. Xie, T. Chen, X. Cheng, and H. Wen, “Image privacy protection scheme
based on high-quality reconstruction DCT compression and nonlinear dynamics,”
Expert Systems with Applications, vol. 257, 124891, 2024.
DOI: 10.1016/j.eswa.2024.124891
~~~

## 版本说明

本开源代码受人员变动、实验室搬迁、设备损坏等多种因素影响，代码版本可能存在细微差异，代码可能为早期 Demo 版本或迭代修复过程中的中间版本，但项目对应的核心思想与实现方法保持一致。
