using System;
using System.IO;
using System.IO.Compression;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace FileExtensionValidation.Test
{
    [TestClass]
    public class DocumentPackageValidationTests
    {
        [TestMethod]
        public void ZipBasedFixturesMatchOnlyTheirOwnDocumentType()
        {
            var fixtures = new[] { ("9.docx", ".docx"), ("12.xlsx", ".xlsx"), ("7.pptx", ".pptx"),
                ("10.odt", ".odt"), ("11.ods", ".ods"), ("24.odp", ".odp"), ("26.odg", ".odg"), ("36.zip", ".zip") };
            string[] extensions = { ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".odg", ".odf" };
            foreach (var fixture in fixtures)
            {
                string path = Path.Combine(AppContext.BaseDirectory, "Files", fixture.Item1);
                byte[] data = File.ReadAllBytes(path);
                foreach (string extension in extensions)
                {
                    bool expected = extension == fixture.Item2;
                    Assert.AreEqual(expected, FileExtensionValidator.IsValidFileExtension("file" + extension, data, null), fixture.Item1 + extension);
                    using (var stream = File.OpenRead(path))
                    {
                        stream.Position = 1;
                        Assert.AreEqual(expected, FileExtensionValidator.IsValidFileExtension("file" + extension, stream, null), fixture.Item1 + extension);
                        Assert.AreEqual(1L, stream.Position);
                    }
                }
            }
        }

        [TestMethod]
        public void RejectsMalformedAndSpoofedPackages()
        {
            byte[] original = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Files", "9.docx"));
            foreach (string mutation in new[] { "missing", "wrongtype", "wrongroot", "external", "duplicate", "dtd", "oversized" })
            {
                using (var buffer = new MemoryStream())
                {
                    buffer.Write(original, 0, original.Length);
                    using (var zip = new ZipArchive(buffer, ZipArchiveMode.Update, true))
                    {
                        if (mutation == "missing")
                            zip.GetEntry("word/document.xml").Delete();
                        else if (mutation == "duplicate")
                            WriteEntry(zip, "WORD/DOCUMENT.XML", "fake");
                        else if (mutation == "wrongroot")
                            ReplaceEntry(zip, "word/document.xml", "<fake />");
                        else if (mutation == "wrongtype")
                            ReplaceEntry(zip, "[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types' />");
                        else if (mutation == "dtd")
                            ReplaceEntry(zip, "_rels/.rels", "<!DOCTYPE Relationships [<!ENTITY x 'test'>]><Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'>&x;</Relationships>");
                        else if (mutation == "oversized")
                            ReplaceEntry(zip, "_rels/.rels", new string('x', 1024 * 1024 + 1));
                        else
                            ReplaceEntry(zip, "_rels/.rels", "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Type='http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument' Target='word/document.xml' TargetMode='External'/></Relationships>");
                    }
                    Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.docx", buffer.ToArray(), null), mutation);
                }
            }
            Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.docx", new byte[] { 0x50, 0x4b, 0x03, 0x04 }, null));
        }

        [TestMethod]
        public void RejectsOpenDocumentWithForgedMimeType()
        {
            byte[] original = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "Files", "10.odt"));
            using (var buffer = new MemoryStream())
            {
                buffer.Write(original, 0, original.Length);
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Update, true))
                    ReplaceEntry(zip, "mimetype", "application/vnd.oasis.opendocument.spreadsheet");
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.ods", buffer.ToArray(), null));
            }
            using (var buffer = new MemoryStream())
            {
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, true))
                {
                    WriteEntry(zip, "mimetype", "application/vnd.oasis.opendocument.text");
                    WriteEntry(zip, "content.xml", "<document-content xmlns='urn:oasis:names:tc:opendocument:xmlns:office:1.0'><body/><other><text/></other></document-content>");
                }
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.odt", buffer.ToArray(), null));
            }
        }

        [TestMethod]
        public void RecognizesOpenDocumentFormula()
        {
            using (var buffer = new MemoryStream())
            {
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, true))
                {
                    WriteEntry(zip, "mimetype", "application/vnd.oasis.opendocument.formula");
                    WriteEntry(zip, "content.xml", "<math xmlns='http://www.w3.org/1998/Math/MathML'><mi>x</mi></math>");
                }
                Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("file.odf", buffer.ToArray(), null));
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.odt", buffer.ToArray(), null));
            }
        }

        [TestMethod]
        public void RejectsPackagesExceedingEntryLimit()
        {
            using (var buffer = new MemoryStream())
            {
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, true))
                    for (int i = 0; i < 10001; i++)
                        zip.CreateEntry(i.ToString());
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.docx", buffer.ToArray(), null));
            }
        }

        [TestMethod]
        public void SupportsNonstandardMainPartLocationAndDefaultContentType()
        {
            using (var buffer = new MemoryStream())
            {
                using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, true))
                {
                    WriteEntry(zip, "_rels/.rels", "<Relationships xmlns='http://schemas.openxmlformats.org/package/2006/relationships'><Relationship Type='http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument' Target='custom/main.xml'/></Relationships>");
                    WriteEntry(zip, "[Content_Types].xml", "<Types xmlns='http://schemas.openxmlformats.org/package/2006/content-types'><Default Extension='xml' ContentType='application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml'/></Types>");
                    WriteEntry(zip, "custom/main.xml", "<document xmlns='http://purl.oclc.org/ooxml/wordprocessingml/main'/>");
                }
                Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("file.docx", buffer.ToArray(), null));
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("file.xlsx", buffer.ToArray(), null));
            }
        }

        [TestMethod]
        public void DistinguishesRiffFormsForBothOverloads()
        {
            foreach (var item in new[] { ("15.avi", ".avi", ".wav"), ("25.wav", ".wav", ".avi") })
            {
                string path = Path.Combine(AppContext.BaseDirectory, "Files", item.Item1);
                byte[] data = File.ReadAllBytes(path);
                Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("test" + item.Item2, data, null));
                Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("test" + item.Item3, data, null));
                using (var stream = File.OpenRead(path))
                {
                    Assert.IsTrue(FileExtensionValidator.IsValidFileExtension("test" + item.Item2, stream, null));
                    Assert.IsFalse(FileExtensionValidator.IsValidFileExtension("test" + item.Item3, stream, null));
                }
            }
        }

        private static void ReplaceEntry(ZipArchive zip, string name, string content)
        {
            zip.GetEntry(name).Delete();
            WriteEntry(zip, name, content);
        }

        private static void WriteEntry(ZipArchive zip, string name, string content)
        {
            using (var writer = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false)))
                writer.Write(content);
        }
    }
}
