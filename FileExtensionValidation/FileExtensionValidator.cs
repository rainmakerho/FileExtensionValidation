using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using OpenMcdf;

namespace FileExtensionValidation
{
    public static class FileExtensionValidator
    {
        //https://en.wikipedia.org/wiki/List_of_file_signatures
        //https://www.filesignatures.net/index.php
        //https://www.garykessler.net/library/file_sigs.html (作者已退休，於 2025 轉交 SEARCH 團隊維護 https://filesig.search.org/)
        //https://www.garykessler.net/library/file_sigs_GCK_latest.html
        //https://asecuritysite.com/forensics/magic
        private static Dictionary<string, List<(byte[] Signature, int Offset, int Skip, byte[] SecondSignature)>> fileSignature
            = new Dictionary<string, List<(byte[] Signature, int Offset, int Skip, byte[] SecondSignature)>>() {
        { ".DOC", new List<(byte[], int, int, byte[])> { (new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0, 0, new byte[] { }) } },
        { ".DOCX", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04 } , 0, 0, new byte[] { }),
                                (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                            } },
        { ".PDF", new List<(byte[], int, int, byte[])> { (new byte[] { 0x25, 0x50, 0x44, 0x46 } , 0, 0, new byte[] { }) } },
        { ".ZIP", new List<(byte[], int, int, byte[])>
                                {
                                    (new byte[] { 0x50, 0x4B, 0x03, 0x04 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x4C, 0x49, 0x54, 0x55 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x53, 0x70, 0x58 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x57, 0x69, 0x6E, 0x5A, 0x69, 0x70 }, 0, 0, new byte[] { })
                                    }
                                },
        { ".PNG", new List<(byte[], int, int, byte[])> { (new byte[] { 0x89, 0x50, 0x4E, 0x47 }, 0, 0, new byte[] { })} },
        { ".JPG", new List<(byte[], int, int, byte[])>
                        {
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE1 }, 0, 6, new byte[] { 0x45, 0x78, 0x69, 0x66, 0x00, 0x00}),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE8 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE2 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE3 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xDB }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xEE }, 0, 0, new byte[] { }),
                            }
                        },
        { ".JPEG", new List<(byte[], int, int, byte[])>
                            {
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE0 }, 0, 0, new byte[] { }),
                                 (new byte[] { 0xFF, 0xD8, 0xFF, 0xE1 }, 0, 6, new byte[] { 0x45, 0x78, 0x69, 0x66, 0x00, 0x00}),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE8 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE2 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xE3 }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xDB }, 0, 0, new byte[] { }),
                                (new byte[] { 0xFF, 0xD8, 0xFF, 0xEE }, 0, 0, new byte[] { }),
                            }
                            },
        { ".XLS",new List<(byte[], int, int, byte[])>
                                {
                                    (new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x10}, 512, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x1F}, 512, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x22}, 512, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x23}, 512, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x28}, 512, 0, new byte[] { }),
                                    (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x29}, 512, 0, new byte[] { })
                                }
                                },
        { ".XLSX", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04 } , 0, 0, new byte[] { }),
                                        (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                } },
        { ".GIF", new List<(byte[], int, int, byte[])> { (new byte[] { 0x47, 0x49, 0x46, 0x38 }, 0, 0, new byte[] { }) } },
        { ".7Z",new List<(byte[], int, int, byte[])> { (new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, 0, 0, new byte[] { }) } },
        { ".BMP", new List<(byte[], int, int, byte[])> { (new byte[] { 0x42, 0x4D }, 0, 0, new byte[] { }) } },
        { ".TIF",new List<(byte[], int, int, byte[])> { (new byte[] { 0x49, 0x20, 0x49 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x49, 0x49, 0x2A, 0x00 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x4D, 0x4D, 0x00, 0x2A }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x4D, 0x4D, 0x00, 0x2B }, 0, 0, new byte[] { }),
                                }
                              },
        { ".TIFF",new List<(byte[], int, int, byte[])> { (new byte[] { 0x49, 0x20, 0x49 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x49, 0x49, 0x2A, 0x00 }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x4D, 0x4D, 0x00, 0x2A }, 0, 0, new byte[] { }),
                                    (new byte[] { 0x4D, 0x4D, 0x00, 0x2B }, 0, 0, new byte[] { }),
                                }
                              },
        { ".RTF", new List<(byte[], int, int, byte[])> { (new byte[] { 0x7B, 0x5C, 0x72, 0x74, 0x66, 0x31 },0, 0, new byte[] { })
                                }
                               },
        { ".PPT", new List<(byte[], int, int, byte[])> { (new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0, 0, new byte[] { }),
                                (new byte[] { 0x00, 0x6E, 0x1E, 0xF0}, 512, 0, new byte[] { }),
                                (new byte[] { 0x0F, 0x00, 0xE8, 0x03}, 512, 0, new byte[] { }),
                                (new byte[] { 0xA0, 0x46, 0x1D, 0xF0}, 512, 0, new byte[] { }),
                                (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x0E, 0x00, 0x00, 0x00}, 512, 0, new byte[] { }),
                                (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x1C, 0x00, 0x00, 0x00}, 512, 0, new byte[] { }),
                                (new byte[] { 0xFD, 0xFF, 0xFF, 0xFF, 0x43, 0x00, 0x00, 0x00}, 512, 0, new byte[] { }),
                                }
                                },
        { ".PPTX", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".ODF", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".ODG", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".ODP", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".ODS", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".ODT", new List<(byte[], int, int, byte[])> { (new byte[] { 0x50, 0x4B, 0x03, 0x04}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x05, 0x06}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x50, 0x4B, 0x07, 0x08}, 0, 0, new byte[] { }),
                                }
                                },
        { ".MPG", new List<(byte[], int, int, byte[])> { (new byte[] { 0x00, 0x00, 0x01, 0xBA}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x00, 0x00, 0x01, 0xB3}, 0, 0, new byte[] { }),
                                }
                                },
        { ".MPEG", new List<(byte[], int, int, byte[])> { (new byte[] { 0x00, 0x00, 0x01, 0xBA}, 0, 0, new byte[] { }),
                                    (new byte[] { 0x00, 0x00, 0x01, 0xB3}, 0, 0, new byte[] { }),
                                }
                                },
        { ".AVI", new List<(byte[], int, int, byte[])> { (new byte[] { 0x52, 0x49, 0x46, 0x46}, 0, 0, new byte[] { }),
                                }
                                },
        { ".WMV", new List<(byte[], int, int, byte[])> { (new byte[] { 0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11}, 0, 0, new byte[] { }),
                                }
                                },
        { ".RM", new List<(byte[], int, int, byte[])> { (new byte[] { 0x2E, 0x52, 0x4D, 0x46}, 0, 0, new byte[] { }),
                                }
                                },
        { ".MOV", new List<(byte[], int, int, byte[])> { (new byte[] { 0x66, 0x74, 0x79, 0x70, 0x71, 0x74, 0x20, 0x20}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x6D, 0x6F, 0x6F, 0x76}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x66, 0x72, 0x65, 0x65}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x6D, 0x64, 0x61, 0x74}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x77, 0x69, 0x64, 0x65}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x70, 0x6E, 0x6F, 0x74}, 4, 0, new byte[] { }),
                                            (new byte[] { 0x73, 0x6B, 0x69, 0x70}, 4, 0, new byte[] { })
                                }
                                },
        { ".MKV", new List<(byte[], int, int, byte[])> { (new byte[] { 0x1A, 0x45, 0xDF, 0xA3}, 0, 0, new byte[] { })                                            
                                }
                                },
        { ".RAR", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00 }, 0, 0, new byte[] { })
                                }
                                },
        { ".3GP", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70 }, 0, 0, new byte[] { }),
                                           (new byte[] { 0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70 }, 0, 0, new byte[] { }),
                                           (new byte[] { 0x66, 0x74, 0x79, 0x70, 0x33, 0x67, 0x70}, 4, 0, new byte[] { })
                                }
                                },
        { ".MP3", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x49, 0x44, 0x33 }, 0, 0, new byte[] { }),
                                           (new byte[] { 0xFF, 0xFB }, 0, 0, new byte[] { })
                                }
                                },
        { ".WAV", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x52, 0x49, 0x46, 0x46 }, 0, 0, new byte[] { })
                                }
                                },
        { ".MP4", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x66, 0x74, 0x79, 0x70 }, 4, 0, new byte[] { })                                           
                                }
                                },
        { ".M4V", new List<(byte[], int, int, byte[])>{ (new byte[] { 0x66, 0x74, 0x79, 0x70, 0x6D, 0x70, 0x34, 0x32 }, 4, 0, new byte[] { }),
                                           (new byte[] { 0x66, 0x74, 0x79, 0x70, 0x4D, 0x34, 0x56, 0x20 }, 4, 0, new byte[] { })
                                }
                                },
        { ".MSI", new List<(byte[], int, int, byte[])>
                    {
                        (new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }, 0, 0, new byte[] { })
                    }
        }
        };
        
        public static bool IsValidFileExtension(string fileName, byte[] fileData, byte[] allowedChars)
        {
            if (string.IsNullOrEmpty(fileName) || fileData == null || fileData.Length == 0)
            {
                return false;
            }

            bool flag = false;
            string ext = Path.GetExtension(fileName);
            if (string.IsNullOrEmpty(ext))
            {
                return false;
            }

            ext = ext.ToUpperInvariant();

            if (ext == ".DOC" || ext == ".XLS" || ext == ".PPT")
            {
                using (var stream = new MemoryStream(fileData, false))
                    return IsLegacyOfficeFile(ext, stream);
            }

            if (DocumentPackageValidator.Supports(ext))
            {
                using (var stream = new MemoryStream(fileData, false))
                    return DocumentPackageValidator.IsValid(ext, stream);
            }

            if (ext == ".AVI" || ext == ".WAV")
                return IsRiffFile(ext, fileData);

            if (ext.Equals(".TXT") || ext.Equals(".CSV") || ext.Equals(".PRN"))
            {
                foreach (byte b in fileData)
                {                    
                    if (b > 0xFF)
                    {
                        if (allowedChars != null)
                        {
                            if (!allowedChars.Contains(b))
                            {
                                return false;
                            }
                        }
                        else
                        {
                            return false;
                        }
                    }
                }

                return true;
            }

            if (!fileSignature.ContainsKey(ext))
            {
                return false;
            }

            List<(byte[] Signature, int Offset, int Skip, byte[] SecondSignature)> sigs = fileSignature[ext];
            foreach (var sig in sigs)
            {
                byte[] b = sig.Signature;
                int offset = sig.Offset;
                var curFileSig = new byte[b.Length];
                Array.Copy(fileData.Skip(offset).ToArray(), curFileSig, b.Length);
                flag = curFileSig.SequenceEqual(b);
                int skip = sig.Skip;
                if (skip > 0 && flag)
                {
                    byte[] secondSignature = sig.SecondSignature;
                    var secondFileSig = new byte[secondSignature.Length];
                    Array.Copy(fileData.Skip(skip).ToArray(), secondFileSig, secondSignature.Length);
                    flag = secondFileSig.SequenceEqual(secondSignature);
                }
                if (flag) break;
            }

            if (flag)
            {
                if (ext == ".MSI")
                    return IsMsiFile(fileData);
            }

            return flag;
        }

        public static bool IsValidFileExtension(string fileName, FileStream fs, byte[] allowedChars)
        {
            bool flag = false;
            string ext = Path.GetExtension(fileName);
            if (string.IsNullOrEmpty(ext))
            {
                return false;
            }

            ext = ext.ToUpperInvariant();

            if (ext == ".DOC" || ext == ".XLS" || ext == ".PPT")
                return IsLegacyOfficeFile(ext, fs);

            if (DocumentPackageValidator.Supports(ext))
                return DocumentPackageValidator.IsValid(ext, fs);

            if (ext == ".AVI" || ext == ".WAV")
            {
                long originalPosition = fs.Position;
                try
                {
                    fs.Position = 0;
                    using (var reader = new BinaryReader(fs, Encoding.UTF8, true))
                        return IsRiffFile(ext, reader.ReadBytes(12));
                }
                finally
                {
                    fs.Position = originalPosition;
                }
            }

            if (ext.Equals(".TXT") || ext.Equals(".CSV") || ext.Equals(".PRN"))
            {
                var fileData = new byte[fs.Length];
                fs.Read(fileData, 0, Convert.ToInt32(fs.Length));

                foreach (byte b in fileData)
                {
                    if (b > 0x7F)
                    {
                        if (allowedChars != null)
                        {
                            if (!allowedChars.Contains(b))
                            {
                                return false;
                            }
                        }
                        else
                        {
                            return false;
                        }
                    }
                }

                return true;
            }

            if (!fileSignature.ContainsKey(ext))
            {
                return false;
            }

            List<(byte[] Signature, int Offset, int Skip, byte[] SecondSignature)> sigs = fileSignature[ext];
            foreach (var sig in sigs)
            {
                byte[] b = sig.Signature;
                int offset = sig.Offset;
                var curFileSig = new byte[b.Length];
                fs.Position = offset;
                fs.Read(curFileSig, 0, b.Length);
                flag = curFileSig.SequenceEqual(b);
                int skip = sig.Skip;
                if (skip > 0 && flag)
                {
                    byte[] secondSignature = sig.SecondSignature;
                    var secondFileSig = new byte[secondSignature.Length];
                    fs.Position = skip;
                    fs.Read(secondFileSig, 0, secondSignature.Length);
                    flag = secondFileSig.SequenceEqual(secondSignature);
                }
                if (flag) break;
            }

            if (flag)
            {
                if (ext == ".MSI")
                    return IsMsiFile(fs);
            }

            return flag;
        }

        private static bool IsRiffFile(string extension, byte[] header)
        {
            if (header.Length < 12)
                return false;
            string form = extension == ".AVI" ? "AVI " : "WAVE";
            return Encoding.ASCII.GetString(header, 0, 4) == "RIFF"
                && Encoding.ASCII.GetString(header, 8, 4) == form;
        }

        private static bool IsLegacyOfficeFile(string extension, Stream stream)
        {
            long originalPosition = stream.Position;
            try
            {
                stream.Position = 0;
                using (var reader = new BinaryReader(stream, Encoding.UTF8, true))
                {
                    byte[] signature = reader.ReadBytes(8);
                    if (!signature.SequenceEqual(new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 }))
                    {
                        // BIFF workbooks may also be stored without an OLE container.
                        return extension == ".XLS" && IsWorkbookHeader(signature, stream.Length);
                    }
                }

                using (var storage = RootStorage.Open(stream, StorageModeFlags.LeaveOpen))
                {
                    if (extension == ".DOC")
                    {
                        if (!storage.TryOpenStream("WordDocument", out var word))
                            return false;
                        using (word)
                        using (var reader = new BinaryReader(word, Encoding.UTF8, true))
                        {
                            if (word.Length < 32 || reader.ReadUInt16() != 0xA5EC || reader.ReadUInt16() < 0x00C1)
                                return false;
                            word.Position = 10;
                            ushort flags = reader.ReadUInt16();
                            ushort compatibleVersion = reader.ReadUInt16();
                            if ((flags & 0x1000) == 0 || (compatibleVersion != 0x00BF && compatibleVersion != 0x00C1))
                                return false;
                            string tableName = (flags & 0x0200) != 0 ? "1Table" : "0Table";
                            if (!storage.TryOpenStream(tableName, out var table))
                                return false;
                            using (table)
                                return table.Length > 0;
                        }
                    }

                    if (extension == ".XLS")
                    {
                        if (!storage.TryOpenStream("Workbook", out var workbook) &&
                            !storage.TryOpenStream("Book", out workbook))
                            return false;
                        using (workbook)
                        using (var reader = new BinaryReader(workbook, Encoding.UTF8, true))
                            return IsWorkbookHeader(reader.ReadBytes(8), workbook.Length);
                    }

                    if (!storage.TryOpenStream("PowerPoint Document", out var presentation))
                        return false;
                    using (presentation)
                    {
                        if (presentation.Length < 8 || !storage.TryOpenStream("Current User", out var currentUser))
                            return false;
                        using (currentUser)
                        using (var reader = new BinaryReader(currentUser, Encoding.UTF8, true))
                        {
                            if (currentUser.Length < 28 || reader.ReadUInt16() != 0 || reader.ReadUInt16() != 0x0FF6)
                                return false;
                            uint recordLength = reader.ReadUInt32();
                            uint size = reader.ReadUInt32();
                            uint token = reader.ReadUInt32();
                            uint editOffset = reader.ReadUInt32();
                            return recordLength >= 20 && recordLength <= currentUser.Length - 8 && size == 20
                                && (token == 0xE391C05F || token == 0xF3D1C4DF)
                                && editOffset <= presentation.Length - 8;
                        }
                    }
                }
            }
            catch (OpenMcdf.FileFormatException)
            {
                return false;
            }
            catch (EndOfStreamException)
            {
                return false;
            }
            finally
            {
                stream.Position = originalPosition;
            }
        }

        private static bool IsWorkbookHeader(byte[] header, long length)
        {
            if (header.Length < 8)
                return false;
            ushort type = (ushort)(header[0] | header[1] << 8);
            ushort size = (ushort)(header[2] | header[3] << 8);
            ushort version = (ushort)(header[4] | header[5] << 8);
            ushort substream = (ushort)(header[6] | header[7] << 8);
            return (type == 0x0809 || type == 0x0409 || type == 0x0209 || type == 0x0009)
                && size >= 4 && size <= length - 4
                && (version == 0x0600 || version == 0x0500 || version == 0x0400 || version == 0x0300 || version == 0x0200)
                && (substream == 0x0005 || substream == 0x0010);
        }

        private static bool IsMsiFile(byte[] fileData)
        {
            using (var stream = new MemoryStream(fileData, false))
                return IsMsiFile(stream);
        }

        private static bool IsMsiFile(Stream stream)
        {
            long originalPosition = stream.Position;

            try
            {
                if (stream.Length < 512)
                    return false;

                using (var reader = new BinaryReader(stream, Encoding.UTF8, true))
                {
                    stream.Position = 0;
                    byte[] oleSignature = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };

                    if (!reader.ReadBytes(oleSignature.Length).SequenceEqual(oleSignature))
                        return false;

                    stream.Position = 30;
                    int sectorShift = reader.ReadUInt16();
                    if (sectorShift != 9 && sectorShift != 12)
                        return false;

                    stream.Position = 48;
                    uint directorySectorId = reader.ReadUInt32();
                    long directoryOffset = ((long)directorySectorId + 1) * (1L << sectorShift);
                    if (directoryOffset + 128 > stream.Length)
                        return false;

                    stream.Position = directoryOffset + 66;
                    if (reader.ReadByte() != 5)
                        return false;

                    stream.Position = directoryOffset + 80;
                    byte[] clsidBytes = reader.ReadBytes(16);
                    if (clsidBytes.Length != 16)
                        return false;

                    Guid clsid = new Guid(clsidBytes);
                    return clsid == new Guid("000C1084-0000-0000-C000-000000000046")
                        || clsid == new Guid("000C1082-0000-0000-C000-000000000046")
                        || clsid == new Guid("000C1086-0000-0000-C000-000000000046");
                }
            }
            finally
            {
                stream.Position = originalPosition;
            }
        }
    }
}
