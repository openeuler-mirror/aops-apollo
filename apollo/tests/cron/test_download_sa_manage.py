#!/usr/bin/python3
# ******************************************************************************
# Copyright (c) Huawei Technologies Co., Ltd. 2021-2021. All rights reserved.
# licensed under the Mulan PSL v2.
# You can use this software according to the terms and conditions of the Mulan PSL v2.
# You may obtain a copy of Mulan PSL v2 at:
#     http://license.coscl.org.cn/MulanPSL2
# THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
# PURPOSE.
# See the Mulan PSL v2 for more details.
# ******************************************************************************/
"""
Time:
Author:
Description: tests for apollo.cron.download_advisory.DownloadSATask
"""
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

import retrying
import sqlalchemy
from vulcanus.restful.resp.state import SUCCEED, DATABASE_INSERT_ERROR

from apollo.cron.download_advisory import DownloadSATask
from apollo.database.proxy.cve import CveProxy


MOCK_CVRF_URL = "https://repo.openeuler.org/security/data/cvrf"


class TestDownloadSATask(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.advisory_dir = os.path.join(self.temp_dir.name, "advisory_download")
        os.makedirs(self.advisory_dir)
        self.download_sa_task = DownloadSATask(MOCK_CVRF_URL)
        # the class attribute accumulates across cases, reset per case
        DownloadSATask.save_sa_record = []

    def _write_advisory_file(self, file_name: str) -> str:
        file_path = os.path.join(self.advisory_dir, file_name)
        with open(file_path, 'w', encoding='utf-8') as f_out:
            f_out.write("<mock/>")
        return file_path

    @mock.patch('apollo.cron.download_advisory.CveProxy',
                side_effect=sqlalchemy.exc.SQLAlchemyError("Connection error"))
    def test_task_enter_should_return_none_when_database_connect_fail(self, mock_proxy):
        self.assertIsNone(self.download_sa_task.execute())

    def test_task_should_return_none_when_cvrf_url_is_empty(self):
        task = DownloadSATask("")
        with mock.patch.object(DownloadSATask, "_dirs", return_value=True):
            self.assertIsNone(task.execute())

    def test_task_should_return_none_when_create_advisory_dir_fail(self):
        """_dirs returns False when the temp storage directory cannot be created"""
        task = DownloadSATask(MOCK_CVRF_URL)
        with mock.patch('apollo.cron.download_advisory.os.makedirs',
                        side_effect=IOError("no space")):
            self.assertIsNone(task.execute())

    def test_save_security_advisory_to_database_should_record_nothing_when_dir_is_empty(self):
        proxy = mock.Mock()
        with mock.patch.object(DownloadSATask, "save_sa_record", []):
            self.assertIsNone(
                self.download_sa_task.save_security_advisory_to_database(proxy, self.advisory_dir))
        proxy.save_advisory_download_record.assert_called_once_with([])

    def test_save_security_advisory_to_database_should_record_fail_when_parse_fail(self):
        self._write_advisory_file("2022-1112.xml")
        proxy = mock.Mock()
        proxy.save_advisory_download_record.return_value = SUCCEED
        with mock.patch('apollo.cron.download_advisory.parse_security_advisory',
                        side_effect=KeyError("mock")):
            self.assertIsNone(
                self.download_sa_task.save_security_advisory_to_database(proxy, self.advisory_dir))

        self.assertEqual(
            DownloadSATask.save_sa_record,
            [{"advisory_year": "2022", "advisory_serial_number": "1112", "download_status": False}],
        )
        proxy.save_advisory_download_record.assert_called_once()

    def test_save_security_advisory_to_database_should_record_by_save_status(self):
        self._write_advisory_file("2022-1112.xml")
        proxy = mock.Mock()
        mock_cvrf_info = mock.Mock()
        with mock.patch('apollo.cron.download_advisory.parse_security_advisory',
                        return_value=mock_cvrf_info):
            proxy.save_security_advisory.return_value = SUCCEED
            self.assertIsNone(
                self.download_sa_task.save_security_advisory_to_database(proxy, self.advisory_dir))
            self.assertEqual(
                DownloadSATask.save_sa_record,
                [{"advisory_year": "2022", "advisory_serial_number": "1112", "download_status": True}],
            )
            # the sa year/number are cleared before saving: the table derives
            # them from the advisory id itself
            self.assertIsNone(mock_cvrf_info.sa_year)
            self.assertIsNone(mock_cvrf_info.sa_number)
            proxy.save_security_advisory.assert_called_once()

            DownloadSATask.save_sa_record = []
            proxy.save_security_advisory.return_value = DATABASE_INSERT_ERROR
            self.assertIsNone(
                self.download_sa_task.save_security_advisory_to_database(proxy, self.advisory_dir))
            self.assertEqual(
                DownloadSATask.save_sa_record,
                [{"advisory_year": "2022", "advisory_serial_number": "1112", "download_status": False}],
            )

    def test_get_response_should_raise_retry_error_when_request_always_fail(self):
        """exhausting the result-based attempts raises retrying.RetryError"""
        with mock.patch('urllib.request.urlopen',
                        side_effect=urllib.error.URLError("mock urlopen error")):
            self.assertRaises(retrying.RetryError, DownloadSATask.get_response, "https://mock-url")

    @mock.patch.object(DownloadSATask, "get_response", return_value=b"2021/cvrf-openEuler-SA-2021-1022.xml\r\n\r\n")
    def test_get_advisory_url_list_should_parse_index_and_skip_empty_lines(self, mock_get_response):
        self.assertEqual(
            self.download_sa_task.get_advisory_url_list(),
            ["cvrf-openEuler-SA-2021-1022.xml"],
        )

    @mock.patch.object(DownloadSATask, "get_response", return_value="")
    def test_get_advisory_url_list_should_return_empty_list_when_request_failed(self, mock_get_response):
        self.assertEqual(self.download_sa_task.get_advisory_url_list(), [])

    @mock.patch.object(DownloadSATask, "get_advisory_url_list", return_value=[])
    def test_get_incremental_sa_name_list_should_return_empty_list_when_request_failed(
        self, mock_get_advisory_url_list
    ):
        download_succeed_record = []
        for i in range(2):
            record = mock.Mock()
            record.advisory_year = "2022"
            record.advisory_serial_number = str(1121 + i)
            download_succeed_record.append(record)
        self.assertEqual(
            self.download_sa_task.get_incremental_sa_name_list(download_succeed_record), [])

    @mock.patch.object(DownloadSATask, "get_advisory_url_list")
    def test_get_incremental_sa_name_list_should_return_difference(self, mock_get_advisory_url_list):
        mock_get_advisory_url_list.return_value = [
            "cvrf-openEuler-SA-2022-1123.xml",
            "cvrf-openEuler-SA-2022-1121.xml",
            "cvrf-openEuler-SA-2022-1122.xml",
        ]
        download_succeed_record = []
        for i in range(2):
            record = mock.Mock()
            record.advisory_year = "2022"
            record.advisory_serial_number = str(1121 + i)
            download_succeed_record.append(record)
        self.assertEqual(
            self.download_sa_task.get_incremental_sa_name_list(download_succeed_record),
            ["cvrf-openEuler-SA-2022-1123.xml"],
        )

    @mock.patch.object(DownloadSATask, "get_response", return_value="")
    def test_download_security_advisory_should_record_fail_when_response_empty(self, mock_get_response):
        self.download_sa_task.download_security_advisory("cvrf-openEuler-SA-2022-1111.xml")
        self.assertEqual(
            DownloadSATask.save_sa_record,
            [{"advisory_year": "2022", "advisory_serial_number": "1111", "download_status": False}],
        )

    def test_download_security_advisory_should_save_file_when_response_ok(self):
        """a successful download writes the response into the saved path"""
        saved = os.path.join(self.advisory_dir, "cvrf-openEuler-SA-2022-1111.xml")
        with mock.patch('apollo.cron.download_advisory.ADVISORY_SAVED_PATH', self.advisory_dir), \
                mock.patch.object(DownloadSATask, "get_response", return_value=b"<mock/>"):
            self.assertIsNone(
                self.download_sa_task.download_security_advisory("cvrf-openEuler-SA-2022-1111.xml"))

        self.assertTrue(os.path.isfile(saved))
        # a successful download is not recorded as a failure
        self.assertEqual(DownloadSATask.save_sa_record, [])


if __name__ == "__main__":
    unittest.main()
