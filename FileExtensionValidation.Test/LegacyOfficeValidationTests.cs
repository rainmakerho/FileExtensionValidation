using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using OpenMcdf;

namespace FileExtensionValidation.Test
{
    [TestClass]
    public class LegacyOfficeValidationTests
    {
        [TestMethod]
        public void OfficeFixturesAreAcceptedOnlyForTheirOwnExtensions()
        {
            foreach (var fixture in new[] { ("8.doc", ".doc"), ("13.xls", ".xls"), ("6.ppt", ".ppt") })
            {
                string path = Path.Combine(AppContext.BaseDirectory, "Files", fixture.Item1);
                byte[] data = File.ReadAllBytes(path);
                foreach (string extension in new[] { ".doc", ".xls", ".ppt" })
                {
                    bool expected = extension == fixture.Item2;
                    Assert.AreEqual(expected, FileExtensionValidator.IsValidFileExtension("test" + extension, data, null), fixture.Item1 + extension);
                    using (var stream = File.OpenRead(path))
                    {
                        stream.Position = 1;
                        Assert.AreEqual(expected, FileExtensionValidator.IsValidFileExtension("test" + extension, stream, null), fixture.Item1 + extension);
                        Assert.AreEqual(1L, stream.Position);
                    }
                }
            }
        }

        [TestMethod]
        public void WordRequiresValidFibAndSelectedTable()
        {
            string path = Path.Combine(AppContext.BaseDirectory, "Files", "8.doc");
            byte[] original = File.ReadAllBytes(path);
            foreach (int mutation in new[] { 0, 1, 2, 3 })
            {
                using (var buffer = new MemoryStream())
                {
                    buffer.Write(original, 0, original.Length);
                    using (var root = RootStorage.Open(buffer, StorageModeFlags.LeaveOpen))
                    {
                        using (var word = root.OpenStream("WordDocument"))
                        {
                            if (mutation == 0)
                            {
                                word.Position = 0;
                                word.WriteByte(0);
                            }
                            else if (mutation == 1)
                            {
                                word.SetLength(10);
                            }
                            else if (mutation == 2)
                            {
                                word.Position = 11;
                                int high = word.ReadByte();
                                string table = (high & 2) != 0 ? "1Table" : "0Table";
                                root.Delete(table);
                            }
                            else
                            {
                                word.Position = 12;
                                word.WriteByte(0);
                                word.WriteByte(0);
                            }
                        }
                        root.Flush();
                    }
                    AssertInvalidInBothOverloads(".doc", buffer.ToArray());
                }
            }
        }

        [TestMethod]
        public void RecognizesWordFibInMiniStream()
        {
            using (var buffer = new MemoryStream())
            {
                using (var root = RootStorage.Create(buffer, OpenMcdf.Version.V3, StorageModeFlags.LeaveOpen))
                {
                    byte[] fib = new byte[32];
                    fib[0] = 0xEC;
                    fib[1] = 0xA5;
                    fib[2] = 0xC1;
                    fib[11] = 0x10;
                    fib[12] = 0xBF;
                    using (var word = root.CreateStream("WordDocument"))
                        word.Write(fib, 0, fib.Length);
                    using (var table = root.CreateStream("0Table"))
                        table.WriteByte(0);
                    root.Flush();
                }
                Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("test.doc", buffer.ToArray(), null));
            }
        }

        [TestMethod]
        public void RejectsInvalidWorkbookAndPresentationHeaders()
        {
            foreach (var fixture in new[] { ("13.xls", "Workbook", ".xls"), ("6.ppt", "Current User", ".ppt") })
            {
                byte[] original = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Files", fixture.Item1));
                using (var buffer = new MemoryStream())
                {
                    buffer.Write(original, 0, original.Length);
                    using (var root = RootStorage.Open(buffer, StorageModeFlags.LeaveOpen))
                    {
                        using (var stream = root.OpenStream(fixture.Item2))
                        {
                            stream.Position = 0;
                            stream.WriteByte(0xFF);
                        }
                        root.Flush();
                    }
                    AssertInvalidInBothOverloads(fixture.Item3, buffer.ToArray());
                }
            }
        }

        [TestMethod]
        public void RecognizesRawBiffWorkbook()
        {
            byte[] workbook = { 0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
            Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("test.xls", workbook, null));
            string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            try
            {
                File.WriteAllBytes(path, workbook);
                using (var stream = File.OpenRead(path))
                    Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("test.xls", stream, null));
            }
            finally
            {
                File.Delete(path);
            }
            AssertInvalidInBothOverloads(".doc", workbook);
            workbook[6] = 0xFF;
            AssertInvalidInBothOverloads(".xls", workbook);
        }

        [TestMethod]
        public void RejectsUnrelatedAndTruncatedCompoundFiles()
        {
            using (var buffer = new MemoryStream())
            {
                using (var root = RootStorage.Create(buffer, OpenMcdf.Version.V3, StorageModeFlags.LeaveOpen))
                {
                    using (var stream = root.CreateStream("Unrelated"))
                        stream.Write(new byte[64], 0, 64);
                    root.Flush();
                }
                byte[] compound = buffer.ToArray();
                foreach (string extension in new[] { ".doc", ".xls", ".ppt" })
                {
                    AssertInvalidInBothOverloads(extension, compound);
                    AssertInvalidInBothOverloads(extension, new byte[] { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 });
                }
            }
        }

        private static void AssertInvalidInBothOverloads(string extension, byte[] data)
        {
            Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("test" + extension, data, null));
            string path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            try
            {
                File.WriteAllBytes(path, data);
                using (var stream = File.OpenRead(path))
                    Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("test" + extension, stream, null));
            }
            finally
            {
                File.Delete(path);
            }
        }
    }
}
