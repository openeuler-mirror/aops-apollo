#!/usr/bin/python3
# ******************************************************************************
# Copyright (c) Huawei Technologies Co., Ltd. 2021-2021. All rights reserved.
# licensed under the Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#     http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN 'AS IS' BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
# PURPOSE.
# See the Mulan PSL v2 for more details.
# ******************************************************************************/
"""
Time:
Author:
Description:
"""
import os
import tempfile
import unittest

from apollo.handler.cve_handler.manager.parse_advisory import parse_security_advisory
from apollo.function.customize_exception import ParseAdvisoryError


SA_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<cvrfdoc xmlns="http://www.icasi.org/CVRF/schema/cvrf/1.1">
    <DocumentTitle xml:lang="en">mock advisory</DocumentTitle>
    <DocumentTracking>
        <Identification>
            <ID>openEuler-SA-2023-1001</ID>
        </Identification>
    </DocumentTracking>
    <DocumentNotes>
        <Note Title="Synopsis" Type="General" Ordinal="1" xml:lang="en">patchelf security update</Note>
        <Note Title="Affected Component" Type="General" Ordinal="2" xml:lang="en">patchelf</Note>
    </DocumentNotes>
    <ProductTree xmlns="http://www.icasi.org/CVRF/schema/prod/1.1">
        <Branch Type="Product Name" Name="openEuler">
            <FullProductName ProductID="openEuler-22.03-LTS" CPE="cpe">openEuler-22.03-LTS</FullProductName>
        </Branch>
        <Branch Type="Package Arch" Name="aarch64">
            <FullProductName ProductID="patchelf-rpm" CPE="cpe">mock.rpm</FullProductName>
        </Branch>
    </ProductTree>
    <Vulnerability Ordinal="1" xmlns="http://www.icasi.org/CVRF/schema/vuln/1.1">
        <Notes>
            <Note Title="Vulnerability Description" Type="General" Ordinal="1" xml:lang="en">mock description.</Note>
        </Notes>
        <ReleaseDate>2023-01-03</ReleaseDate>
        <CVE>CVE-2022-44940</CVE>
        <Threats>
            <Threat Type="Impact">
                <Description>Critical</Description>
            </Threat>
        </Threats>
        <CVSSScoreSets>
            <ScoreSet>
                <BaseScore>9.1</BaseScore>
            </ScoreSet>
        </CVSSScoreSets>
    </Vulnerability>
</cvrfdoc>"""


class TestParseAdvisory(unittest.TestCase):
    def setUp(self) -> None:
        self.resource = os.path.join(os.path.dirname(__file__), "resource")
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

    def _write_sa(self, content: str) -> str:
        """Writes a security advisory xml into the temp dir and returns its path"""
        filepath = os.path.join(self.temp_dir.name, "mock-SA.xml")
        with open(filepath, 'w', encoding='utf-8') as f_out:
            f_out.write(content)
        return filepath

    def test_parse_security_advisory_should_return_exception_when_not_valid_xml(self):
        error_format_file = os.path.join(self.resource, "error-format.xml")
        self.assertRaises(ParseAdvisoryError, parse_security_advisory, error_format_file)

    def test_parse_security_advisory_should_return_right_cve_when_valid_format_xml(self):
        security_advisory = os.path.join(self.resource, "openEuler-SA-2023-1001.xml")
        result = parse_security_advisory(security_advisory)
        self.assertEqual(len(result.cve_rows), 1)
        self.assertEqual(result.cve_rows[-1]["cve_id"], "CVE-2022-44940")

    def test_parse_security_advisory_should_return_exception_when_exists_repeat_cve(self):
        security_advisory = os.path.join(self.resource, "repeat-SA.xml")
        self.assertRaises(ParseAdvisoryError, parse_security_advisory, security_advisory)

    def test_parse_security_advisory_should_raise_when_file_not_found(self):
        """A non-existing xml path raises ParseAdvisoryError instead of FileNotFoundError"""
        not_exist_file = os.path.join(self.temp_dir.name, "not-exist.xml")
        self.assertRaises(ParseAdvisoryError, parse_security_advisory, not_exist_file)

    def test_parse_security_advisory_should_return_empty_info_when_document_tracking_missing(self):
        """Missing DocumentTracking: no exception, empty SecurityCvrfInfo"""
        content = SA_TEMPLATE.replace("<DocumentTracking>", "<DocumentTrackingRemoved>").replace(
            "</DocumentTracking>", "</DocumentTrackingRemoved>")
        result = parse_security_advisory(self._write_sa(content))

        self.assertEqual(
            (result.cve_rows, result.cve_pkg_rows, result.cve_pkg_docs,
             result.sa_year, result.sa_number),
            ([], [], [], "", ""),
        )

    def test_parse_security_advisory_should_return_empty_info_when_document_notes_missing(self):
        """Missing DocumentNotes (no Affected Component note): empty SecurityCvrfInfo"""
        content = SA_TEMPLATE.replace("<DocumentNotes>", "<DocumentNotesRemoved>").replace(
            "</DocumentNotes>", "</DocumentNotesRemoved>")
        result = parse_security_advisory(self._write_sa(content))

        self.assertEqual(
            (result.cve_rows, result.cve_pkg_rows, result.cve_pkg_docs,
             result.sa_year, result.sa_number),
            ([], [], [], "", ""),
        )

    def test_parse_security_advisory_should_support_single_vulnerability_dict(self):
        """One Vulnerability node is parsed the same as a list of one"""
        result = parse_security_advisory(self._write_sa(SA_TEMPLATE))

        self.assertEqual(len(result.cve_rows), 1)
        self.assertEqual(result.cve_rows[0]["cve_id"], "CVE-2022-44940")
        self.assertEqual(result.cve_rows[0]["cvss_score"], "9.1")
        self.assertEqual(result.sa_year, "2023")
        self.assertEqual(result.sa_number, "1001")
        self.assertEqual(result.cve_pkg_docs[0]["description"], "mock description.")

    def test_parse_security_advisory_should_return_empty_description_when_note_text_missing(self):
        """A Vulnerability Note without 'text' yields an empty description"""
        note_with_text = (
            "<Note Title=\"Vulnerability Description\" Type=\"General\""
            " Ordinal=\"1\" xml:lang=\"en\">mock description.</Note>")
        note_without_text = (
            "<Note Title=\"Vulnerability Description\" Type=\"General\""
            " Ordinal=\"1\" xml:lang=\"en\"></Note>")
        content = SA_TEMPLATE.replace(note_with_text, note_without_text)
        result = parse_security_advisory(self._write_sa(content))

        self.assertEqual(result.cve_pkg_docs[0]["description"], "")

    def test_parse_security_advisory_should_support_single_full_product_name_dict(self):
        """One FullProductName node (dict, not list) is normalized correctly"""
        result = parse_security_advisory(self._write_sa(SA_TEMPLATE))

        self.assertEqual(len(result.cve_pkg_rows), 1)
        self.assertEqual(result.cve_pkg_rows[0]["os_version"], "openEuler-22.03-LTS")
        self.assertEqual(result.cve_pkg_rows[0]["package"], "patchelf")
        self.assertTrue(result.cve_pkg_rows[0]["affected"])
