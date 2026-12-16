using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace FileExtensionValidation
{
    internal static class DocumentPackageValidator
    {
        private const int MaxEntries = 10000;
        private const int MaxMetadataSize = 1024 * 1024;
        private static readonly XNamespace Relationships = "http://schemas.openxmlformats.org/package/2006/relationships";
        private static readonly XNamespace ContentTypes = "http://schemas.openxmlformats.org/package/2006/content-types";

        internal static bool Supports(string extension)
        {
            switch (extension)
            {
                case ".DOCX": case ".XLSX": case ".PPTX":
                case ".ODT": case ".ODS": case ".ODP": case ".ODG": case ".ODF":
                    return true;
                default:
                    return false;
            }
        }

        internal static bool IsValid(string extension, Stream stream)
        {
            long position = stream.Position;
            try
            {
                stream.Position = 0;
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read, true))
                {
                    if (archive.Entries.Count > MaxEntries)
                        return false;
                    var entries = new Dictionary<string, ZipArchiveEntry>(StringComparer.OrdinalIgnoreCase);
                    foreach (var entry in archive.Entries)
                    {
                        if (entries.ContainsKey(entry.FullName))
                            return false;
                        entries.Add(entry.FullName, entry);
                    }
                    if (extension.StartsWith(".OD", StringComparison.Ordinal))
                        return IsOpenDocument(extension, entries);
                    return IsOpenXml(extension, entries);
                }
            }
            catch (InvalidDataException)
            {
                return false;
            }
            catch (XmlException)
            {
                return false;
            }
            catch (UriFormatException)
            {
                return false;
            }
            finally
            {
                stream.Position = position;
            }
        }

        private static bool IsOpenDocument(string extension, Dictionary<string, ZipArchiveEntry> entries)
        {
            string kind;
            switch (extension)
            {
                case ".ODT": kind = "text"; break;
                case ".ODS": kind = "spreadsheet"; break;
                case ".ODP": kind = "presentation"; break;
                case ".ODG": kind = "graphics"; break;
                case ".ODF": kind = "formula"; break;
                default: return false;
            }
            if (!entries.TryGetValue("mimetype", out var mime) || mime.Length > 128 ||
                !entries.TryGetValue("content.xml", out var content) || content.Length == 0)
                return false;
            string expected = "application/vnd.oasis.opendocument." + kind;
            using (var reader = new StreamReader(mime.Open(), Encoding.UTF8, false))
            {
                var buffer = new char[129];
                int count = reader.ReadBlock(buffer, 0, buffer.Length);
                if (new string(buffer, 0, count) != expected)
                    return false;
            }
            const string officeNamespace = "urn:oasis:names:tc:opendocument:xmlns:office:1.0";
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxMetadataSize };
            using (var input = content.Open())
            using (var reader = XmlReader.Create(input, settings))
            {
                if (reader.MoveToContent() != XmlNodeType.Element)
                    return false;
                if (kind == "formula" && reader.LocalName == "math" && reader.NamespaceURI == "http://www.w3.org/1998/Math/MathML")
                    return true;
                if (reader.LocalName != "document-content" || reader.NamespaceURI != officeNamespace)
                    return false;
                bool insideBody = false;
                while (reader.Read())
                {
                    if (reader.NodeType == XmlNodeType.Element && reader.Depth == 1 && reader.LocalName == "body" && reader.NamespaceURI == officeNamespace)
                    {
                        if (reader.IsEmptyElement)
                            return false;
                        insideBody = true;
                    }
                    else if (insideBody && reader.NodeType == XmlNodeType.Element && reader.Depth == 2)
                        return reader.LocalName == (kind == "graphics" ? "drawing" : kind) && reader.NamespaceURI == officeNamespace;
                    else if (insideBody && reader.NodeType == XmlNodeType.EndElement && reader.Depth == 1)
                        return false;
                }
                return false;
            }
        }

        private static bool IsOpenXml(string extension, Dictionary<string, ZipArchiveEntry> entries)
        {
            if (!entries.TryGetValue("_rels/.rels", out var relEntry) ||
                !entries.TryGetValue("[Content_Types].xml", out var typeEntry))
                return false;
            XDocument relationships = ReadXml(relEntry);
            XDocument types = ReadXml(typeEntry);
            if (relationships == null || types == null || relationships.Root?.Name != Relationships + "Relationships" ||
                types.Root?.Name != ContentTypes + "Types")
                return false;

            var officeRelationships = relationships.Root.Elements(Relationships + "Relationship")
                .Where(e => (string)e.Attribute("Type") == "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" ||
                            (string)e.Attribute("Type") == "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument").ToList();
            if (officeRelationships.Count != 1)
                return false;
            XElement relationship = officeRelationships[0];
            string target = (string)relationship.Attribute("Target");
            string targetMode = (string)relationship.Attribute("TargetMode");
            if (string.IsNullOrEmpty(target) || target.IndexOf('\\') >= 0 || target.IndexOf('#') >= 0 || target.IndexOf('?') >= 0 ||
                (targetMode != null && targetMode != "Internal") ||
                !Uri.TryCreate(target, UriKind.Relative, out var relative))
                return false;
            var baseUri = new Uri("http://package.invalid/");
            var resolved = new Uri(baseUri, relative);
            if (resolved.Host != baseUri.Host)
                return false;
            string path = Uri.UnescapeDataString(resolved.AbsolutePath).TrimStart('/');
            if (!entries.TryGetValue(path, out var mainPart) || mainPart.Length == 0)
                return false;

            string expected;
            string rootName;
            string schema;
            switch (extension)
            {
                case ".DOCX": expected = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"; rootName = "document"; schema = "wordprocessingml"; break;
                case ".XLSX": expected = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"; rootName = "workbook"; schema = "spreadsheetml"; break;
                case ".PPTX": expected = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"; rootName = "presentation"; schema = "presentationml"; break;
                default: return false;
            }
            var overrides = types.Root.Elements(ContentTypes + "Override")
                .Where(e => string.Equals((string)e.Attribute("PartName"), "/" + path, StringComparison.OrdinalIgnoreCase)).ToList();
            string contentType;
            if (overrides.Count == 1)
                contentType = (string)overrides[0].Attribute("ContentType");
            else if (overrides.Count == 0)
            {
                string partExtension = Path.GetExtension(path).TrimStart('.');
                var defaults = types.Root.Elements(ContentTypes + "Default")
                    .Where(e => string.Equals((string)e.Attribute("Extension"), partExtension, StringComparison.OrdinalIgnoreCase)).ToList();
                contentType = defaults.Count == 1 ? (string)defaults[0].Attribute("ContentType") : null;
            }
            else
                return false;
            return contentType == expected && HasXmlRoot(mainPart, rootName,
                "http://schemas.openxmlformats.org/" + schema + "/2006/main",
                "http://purl.oclc.org/ooxml/" + schema + "/main");
        }

        private static bool HasXmlRoot(ZipArchiveEntry entry, string name, string transitionalNamespace, string strictNamespace)
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = MaxMetadataSize };
            using (var input = entry.Open())
            using (var reader = XmlReader.Create(input, settings))
            {
                return reader.MoveToContent() == XmlNodeType.Element && reader.LocalName == name &&
                    (reader.NamespaceURI == transitionalNamespace || reader.NamespaceURI == strictNamespace);
            }
        }

        private static XDocument ReadXml(ZipArchiveEntry entry)
        {
            if (entry.Length > MaxMetadataSize)
                return null;
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxMetadataSize
            };
            using (var input = entry.Open())
            using (var reader = XmlReader.Create(input, settings))
                return XDocument.Load(reader);
        }
    }
}
