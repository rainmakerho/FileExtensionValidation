# FileExtensionValidation 方案
> 參考自 [安全框架︰輸入驗證 | 風險降低](https://docs.microsoft.com/zh-tw/azure/security/develop/threat-modeling-tool-input-validation)確定在接受使用者的檔案時已備妥適當的控制 區段中的程式碼，再加以調整。
主要就是讀取檔案中的 signatures(magic numbers or Magic Bytes) 來比較。


## 專案說明
|專案|說明|.NET版本|
|---|---|---|
|FileExtensionValidation| fileSignature 變數記錄附檔名及檔案的 Signatures(包含Offset), IsValidFileExtension Method提供驗證檔案內容是否與附檔名相同。|.NET Standard 2.0|
|FileExtensionValidation.Test|FileExtensionValidation的測試程式，測試檔案會放置在Files目錄之中|.NET 4.6.2|

## How do I install it?

FileExtensionValidation is available on NuGet, so can be installed via the Package Manager:

```
Install-Package FileExtensionValidation
```

## Release Note
1. 2025/07/09 [修正 PNG 的檢查](https://github.com/rainmakerho/FileExtensionValidation/pull/2) v1.0.0.2

## 使用方式

### 傳入 File ByteArrays

```csharp
var fileName = "1.jpg";
var filePath = Path.Combine(_folderPath, fileName);
var fileData = File.ReadAllBytes(filePath);
var isValidFileExtension = FileExtensionValidator.IsValidFileExtension(fileName, fileData, null);
//isValidFileExtension: true 表示通過，false 表示內容與附檔名不符
```

### 傳入 FileStream

```csharp
var fileName = "1.jpg";
var filePath = Path.Combine(_folderPath, fileName);
var fs = File.OpenRead(filePath);
var isValidFileExtension = FileExtensionValidator.IsValidFileExtension(fileName, fs, null);
//isValidFileExtension: true 表示通過，false 表示內容與附檔名不符
```

>註:如果不在驗證的檔案清單中，預設會回傳 False 哦!

`.doc`、`.xls`、`.ppt` 使用 OpenMcdf 解析 OLE 容器並檢查各自的資料流；Word 額外檢查 FibBase 標頭與其指定的 Table 資料流。`.docx`、`.xlsx`、`.pptx` 驗證 ZIP 套件的根關聯與主要文件內容類型；`.odt`、`.ods`、`.odp`、`.odg`、`.odf` 驗證 OpenDocument 的 mimetype 與內容項目。`.avi` 與 `.wav` 會檢查 RIFF 格式類型。

上述檢查是基本格式識別，不是完整文件解析或惡意程式掃描；加密的 OOXML、損毀或不符合這些結構的檔案可能被拒絕。為限制資源使用，ZIP 文件套件最多允許 10,000 個項目，OOXML 關聯和內容類型 XML 各限 1 MiB，讀取 XML 時最多處理 1,048,576 個字元。`.zip`、`.mp4`、`.mov` 等其他格式仍以標頭識別，無法保證區分共用容器或標頭的所有格式。

## 目前 Support 的附檔名

| 附檔名
|--------
| .jpg
| .odt
| .ods
| .xlsx
| .xls
| .avi
| .mov
| .wmv
| .jpeg
| .txt
| .7z
| .gif
| .rm
| .png
| .pdf
| .odp
| .wav
| .odg
| .3pg
| .m4v
| .mkv
| .bmp
| .mp4
| .mpg
| .rar
| .mp3
| .tif
| .mpeg
| .zip
| .rtf
| .ppt
| .pptx
| .doc
| .docx


## 參考資料
[List of file signatures](https://en.wikipedia.org/wiki/List_of_file_signatures)

[File Signatures](https://www.filesignatures.net/index.php)

[GCK'S FILE SIGNATURES TABLE](https://www.garykessler.net/library/file_sigs.html)

## Get Feedback
- [Sharon Tseng (曾佩萱)](mailto:sharon_tseng@gss.com.tw)
- [Rainmaker Ho(亂馬客)](mailto:rainmaker_ho@gss.com.tw)

## License
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
