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
Description: tests for apollo.cron.scan.TimedScanTask
"""
import unittest
from unittest import mock

from redis.exceptions import RedisError
from vulcanus.restful.resp.state import SUCCEED

from apollo.cron.scan import TimedScanTask


MOCK_CLUSTER = {"cluster_id": "mock_cluster", "private_key": "mock_private_key"}


class TestTimedScanTask(unittest.TestCase):
    def setUp(self) -> None:
        self.cve_scan = TimedScanTask()

    @mock.patch('apollo.cron.scan.cache')
    def test_query_scanning_host_should_return_keys_when_cache_has_hosts(self, mock_cache):
        mock_cache.hash.return_value = {"1": 100, "2": 200}

        self.assertEqual(list(self.cve_scan.query_scanning_host()), ["1", "2"])

    @mock.patch('apollo.cron.scan.cache')
    def test_query_scanning_host_should_return_empty_list_when_cache_empty(self, mock_cache):
        mock_cache.hash.return_value = None

        self.assertEqual(self.cve_scan.query_scanning_host(), [])

    @mock.patch('apollo.cron.scan.cache')
    def test_query_scanning_host_should_return_empty_list_on_redis_error(self, mock_cache):
        mock_cache.hash.side_effect = RedisError("mock redis error")

        self.assertEqual(self.cve_scan.query_scanning_host(), [])

    @mock.patch('apollo.cron.scan.BaseResponse')
    @mock.patch('apollo.cron.scan.load_private_key')
    @mock.patch('apollo.cron.scan.sign_data')
    @mock.patch('apollo.cron.scan.cache')
    def test_query_all_host_info_should_filter_scanning_hosts(
        self, mock_cache, mock_sign_data, mock_load_private_key, mock_base_response
    ):
        mock_cache.location_cluster = MOCK_CLUSTER
        mock_base_response.get_response.return_value = {
            "label": SUCCEED,
            "data": [
                {"host_id": 1, "host_name": "scanning", "status": "scanning"},
                {"host_id": 2, "host_name": "idle", "status": "idle"},
            ],
        }

        result = self.cve_scan.query_all_host_info(scanning_hosts_ids=[1])

        self.assertEqual(result, [{"host_id": 2, "host_name": "idle", "status": "idle"}])
        mock_load_private_key.assert_called_once_with("mock_private_key")
        mock_sign_data.assert_called_once()

    @mock.patch('apollo.cron.scan.BaseResponse')
    @mock.patch('apollo.cron.scan.load_private_key')
    @mock.patch('apollo.cron.scan.sign_data')
    @mock.patch('apollo.cron.scan.cache')
    def test_query_all_host_info_should_return_empty_list_when_request_fail(
        self, mock_cache, mock_sign_data, mock_load_private_key, mock_base_response
    ):
        mock_cache.location_cluster = MOCK_CLUSTER
        mock_base_response.get_response.return_value = {"label": "mock_error"}

        self.assertEqual(self.cve_scan.query_all_host_info(scanning_hosts_ids=[]), [])

    @mock.patch('apollo.cron.scan.ScanManager')
    @mock.patch('apollo.cron.scan.cache')
    def test_execute_should_stop_before_scanning_when_cluster_info_missing(self, mock_cache, mock_scan_manager):
        mock_cache.location_cluster = None

        self.assertIsNone(self.cve_scan.execute())

        mock_scan_manager.assert_not_called()

    @mock.patch('apollo.cron.scan.ScanManager')
    @mock.patch.object(TimedScanTask, "query_all_host_info", return_value=[])
    @mock.patch('apollo.cron.scan.cache')
    def test_execute_should_stop_before_scanning_when_no_host_to_scan(
        self, mock_cache, mock_query_all_host_info, mock_scan_manager
    ):
        mock_cache.location_cluster = MOCK_CLUSTER

        self.assertIsNone(self.cve_scan.execute())

        mock_scan_manager.assert_not_called()

    @mock.patch('apollo.cron.scan.ScanManager')
    @mock.patch.object(TimedScanTask, "query_scanning_host")
    @mock.patch('apollo.cron.scan.cache')
    def test_execute_should_run_scan_task_when_pre_handle_succeed(
        self, mock_cache, mock_query_scanning_host, mock_scan_manager
    ):
        mock_cache.location_cluster = MOCK_CLUSTER
        mock_query_scanning_host.return_value = []
        host_info_list = [{"host_id": 1, "host_name": "idle"}]
        with mock.patch.object(TimedScanTask, "query_all_host_info", return_value=host_info_list):
            manager = mock_scan_manager.return_value
            manager.pre_handle.return_value = True

            self.assertIsNone(self.cve_scan.execute())

        mock_scan_manager.assert_called_once_with(mock.ANY, None, host_info_list, "mock_cluster")
        manager.create_task.assert_called_once_with()
        manager.execute_task.assert_called_once_with()

    @mock.patch('apollo.cron.scan.ScanManager')
    @mock.patch.object(TimedScanTask, "query_scanning_host")
    @mock.patch('apollo.cron.scan.cache')
    def test_execute_should_stop_before_execute_task_when_pre_handle_fail(
        self, mock_cache, mock_query_scanning_host, mock_scan_manager
    ):
        mock_cache.location_cluster = MOCK_CLUSTER
        mock_query_scanning_host.return_value = []
        host_info_list = [{"host_id": 1, "host_name": "idle"}]
        with mock.patch.object(TimedScanTask, "query_all_host_info", return_value=host_info_list):
            manager = mock_scan_manager.return_value
            manager.pre_handle.return_value = False

            self.assertIsNone(self.cve_scan.execute())

        manager.create_task.assert_called_once_with()
        manager.execute_task.assert_not_called()


if __name__ == "__main__":
    unittest.main()
