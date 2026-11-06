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
Description: tests for apollo.cron.correct.CorrectTask
"""
import time
import unittest
from unittest import mock

from vulcanus.restful.resp.state import DATABASE_CONNECT_ERROR

from apollo.cron.correct import CorrectTask
from apollo.database.proxy.task.base import TaskProxy


class TestCorrectTask(unittest.TestCase):
    def setUp(self) -> None:
        self.correct_task = CorrectTask()

    def test_abnormal_task_should_return_empty_list_when_input_empty(self):
        self.assertEqual(getattr(CorrectTask, "_abnormal_task")([]), [])
        self.assertEqual(getattr(CorrectTask, "_abnormal_task")(None), [])

    def test_abnormal_task_should_filter_by_time_threshold(self):
        """tasks older than TIMEOUT (900s) are abnormal, fresh ones are not"""
        now = int(time.time())
        tasks = [("stale_task", now - 901), ("fresh_task", now - 100)]

        self.assertEqual(getattr(CorrectTask, "_abnormal_task")(tasks), ["stale_task"])

    def test_abnormal_task_should_convert_create_time_to_int(self):
        """create_time is a numeric string in the proxy result"""
        now = int(time.time())
        tasks = [("stale_task", str(now - 901))]

        self.assertEqual(getattr(CorrectTask, "_abnormal_task")(tasks), ["stale_task"])

    @mock.patch("apollo.cron.correct.CorrectTask._get_scanning_host_info", return_value={})
    @mock.patch('apollo.cron.correct.TaskProxy')
    def test_get_abnormal_task_should_return_filtered_tasks_and_empty_hosts(
        self, mock_task_proxy, mock_scanning
    ):
        now = int(time.time())
        proxy = mock_task_proxy.return_value.__enter__.return_value
        proxy.get_task_create_time.return_value = [
            ("stale_task", now - 901), ("fresh_task", now - 100)]

        self.assertEqual(self.correct_task.get_abnormal_task(), (["stale_task"], {}))

    @mock.patch("apollo.cron.correct.CorrectTask._get_scanning_host_info")
    @mock.patch('apollo.cron.correct.TaskProxy')
    def test_get_abnormal_task_should_return_scanning_hosts(self, mock_task_proxy, mock_scanning):
        proxy = mock_task_proxy.return_value.__enter__.return_value
        proxy.get_task_create_time.return_value = []
        mock_scanning.return_value = {"1": 100, "2": 200}

        self.assertEqual(self.correct_task.get_abnormal_task(), ([], {"1": 100, "2": 200}))

    @mock.patch('apollo.cron.correct.cache')
    def test_get_scanning_host_info_should_return_dict_from_cache(self, mock_cache):
        mock_cache.hash.return_value = {"1": 100}

        self.assertEqual(getattr(CorrectTask, "_get_scanning_host_info")(), {"1": 100})

    @mock.patch('apollo.cron.correct.cache')
    def test_get_scanning_host_info_should_return_empty_dict_when_cache_empty(self, mock_cache):
        mock_cache.hash.return_value = None

        self.assertEqual(getattr(CorrectTask, "_get_scanning_host_info")(), {})

    @mock.patch('apollo.cron.correct.RedisProxy')
    @mock.patch('apollo.cron.correct.cache')
    def test_remove_cached_host_info_should_delete_expired_hosts(self, mock_cache, mock_redis_proxy):
        now = int(time.time())
        mock_cache.hash.return_value = None
        mock_cache.SCANNING_HOST_KEY = "mock_scanning_host_key"
        host_info = {"expired_host": now - 901, "scanning_host": now - 100}

        getattr(CorrectTask, "_remove_cached_host_info")(host_info)

        mock_redis_proxy.redis_connect.hdel.assert_called_once_with(
            "mock_scanning_host_key", "expired_host")

    @mock.patch('apollo.cron.correct.RedisProxy')
    def test_remove_cached_host_info_should_do_nothing_when_all_hosts_fresh(self, mock_redis_proxy):
        now = int(time.time())

        getattr(CorrectTask, "_remove_cached_host_info")({"scanning_host": now - 100})

        mock_redis_proxy.redis_connect.hdel.assert_not_called()

    @mock.patch('apollo.cron.correct.RedisProxy')
    def test_remove_cached_host_info_should_do_nothing_when_host_info_empty(self, mock_redis_proxy):
        getattr(CorrectTask, "_remove_cached_host_info")({})

        mock_redis_proxy.redis_connect.hdel.assert_not_called()

    @mock.patch('apollo.cron.correct.TimedProxy')
    @mock.patch.object(CorrectTask, "get_abnormal_task")
    def test_execute_should_correct_abnormal_tasks_and_hosts(self, mock_get_abnormal_task, mock_timed_proxy):
        mock_get_abnormal_task.return_value = (["stale_task"], {"expired_host": 1})
        mock_proxy = mock_timed_proxy.return_value.__enter__.return_value

        self.assertIsNone(self.correct_task.execute())

        mock_proxy.timed_correct_error_task_status.assert_called_once_with(["stale_task"])

    @mock.patch('apollo.cron.correct.TimedProxy')
    @mock.patch.object(CorrectTask, "get_abnormal_task")
    def test_execute_should_skip_correction_when_nothing_abnormal(self, mock_get_abnormal_task, mock_timed_proxy):
        mock_get_abnormal_task.return_value = ([], [])

        self.assertIsNone(self.correct_task.execute())

        mock_timed_proxy.return_value.__enter__.assert_not_called()

    @mock.patch.object(CorrectTask, "get_abnormal_task")
    def test_execute_should_return_connect_error_when_database_connect_fail(self, mock_get_abnormal_task):
        from vulcanus.exceptions import DatabaseConnectionFailed

        mock_get_abnormal_task.side_effect = DatabaseConnectionFailed("Connection error")

        self.assertEqual(self.correct_task.execute(), DATABASE_CONNECT_ERROR)


if __name__ == "__main__":
    unittest.main()
