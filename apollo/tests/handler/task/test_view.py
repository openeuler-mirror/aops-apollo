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
import time
import unittest
import uuid
from unittest import mock
from unittest.mock import Mock

from vulcanus.restful.resp.state import (
    DATABASE_CONNECT_ERROR,
    PARAM_ERROR,
    SUCCEED,
    UNKNOWN_ERROR,
    REPEAT_TASK_EXECUTION,
    DATABASE_UPDATE_ERROR,
)
from vulcanus.exceptions import DatabaseConnectionFailed
from vulcanus.restful.response import BaseResponse

from apollo.conf.constant import *
from apollo.database.proxy.task.base import TaskProxy
from apollo.database.proxy.task.cve_fix import CveFixTaskProxy
from apollo.handler.task_handler.manager.cve_fix_manager import CveFixManager
from apollo.handler.task_handler.view import VulGenerateCveFixTask, VulExecuteTask
from apollo.tests import BaseTestCase

client = BaseTestCase.create_app()
header = {"Content-Type": "application/json; charset=UTF-8"}
header_with_token = {"Content-Type": "application/json; charset=UTF-8", "access_token": "81fe"}


def fake_verify_token(*args, **kwargs):
    """放行 token 校验, 并在请求上下文中补齐 g.username"""
    from flask import g

    g.username = "mock_user"
    return SUCCEED


class VulGenerteCveTaskTestCase(BaseTestCase):
    def test_handle_should_return_error_when_request_method_is_wrong(self):
        args = {}
        response = client.get(VUL_TASK_CVE_FIX_GENERATE, json=args).json
        self.assertEqual(response.get("message"), 'The method is not allowed for the requested URL.')

    def test_handle_should_return_param_error_when_input_wrong_param(self):
        args = {
            "task_name": "a",
            "description": "1",
            "info": [
                {
                    "cve_id": 1,
                    "host_info": [{"host_id": "id1", "host_name": "name1", "host_ip": "1.1.1.1"}],
                    "reboot": False,
                }
            ],
        }
        response = client.post(VUL_TASK_CVE_FIX_GENERATE, json=args, headers=header_with_token).json
        self.assertEqual(response['label'], PARAM_ERROR)

    @mock.patch.object(BaseResponse, 'verify_token', side_effect=fake_verify_token)
    @mock.patch.object(CveFixTaskProxy, '_create_session',
                       side_effect=DatabaseConnectionFailed("mock connect error"))
    def test_handle_should_return_database_connect_error_when_database_is_wrong(
        self, mock_session, mock_verify_token
    ):
        mock_args = {
            "task_name": "cve fix",
            "description": "fix",
            "accepted": False,
            "takeover": False,
            "info": [
                {
                    "cve_id": "CVE-2022-3736",
                    "host_info": [{"host_id": "4"}],
                }
            ],
        }
        response = client.post(VUL_TASK_CVE_FIX_GENERATE, json=mock_args, headers=header_with_token).json
        self.assertEqual(response['label'], DATABASE_CONNECT_ERROR)

    @mock.patch('apollo.handler.task_handler.view.cache')
    @mock.patch('apollo.handler.task_handler.view.query_user_hosts')
    @mock.patch.object(CveFixTaskProxy, 'generate_cve_task')
    @mock.patch.object(CveFixTaskProxy, 'validate_cves')
    @mock.patch.object(BaseResponse, 'verify_token', side_effect=fake_verify_token)
    def test_handle_should_return_error_when_generate_fail(
        self, mock_verify_token, mock_validate_cves, mock_generate_task, mock_query_user_hosts, mock_cache
    ):
        mock_validate_cves.return_value = True
        mock_generate_task.return_value = UNKNOWN_ERROR, None
        mock_query_user_hosts.return_value = [
            {"host_id": "4", "host_ip": "127.0.0.1", "host_name": "host1"}
        ]
        mock_cache.location_cluster = {"cluster_id": "mock_cluster"}
        mock_args = {
            "task_name": "cve fix",
            "description": "fix",
            "accepted": False,
            "takeover": False,
            "info": [
                {
                    "cve_id": "CVE-2022-3736",
                    "host_info": [{"host_id": "4"}],
                }
            ],
        }
        response = client.post(VUL_TASK_CVE_FIX_GENERATE, json=mock_args, headers=header_with_token).json
        expected_params = dict(
            mock_args,
            check_items=[],
            cluster_id="mock_cluster",
            host_dict={"4": {"host_id": "4", "host_ip": "127.0.0.1", "host_name": "host1"}},
            username="mock_user",
        )
        mock_generate_task.assert_called_once_with(expected_params)
        self.assertEqual(response['label'], UNKNOWN_ERROR)

    @mock.patch('apollo.handler.task_handler.view.cache')
    @mock.patch('apollo.handler.task_handler.view.query_user_hosts')
    @mock.patch.object(CveFixTaskProxy, 'generate_cve_task')
    @mock.patch.object(CveFixTaskProxy, 'validate_cves')
    @mock.patch.object(BaseResponse, 'verify_token', side_effect=fake_verify_token)
    def test_handle_should_return_task_id_when_generate_succeed(
        self, mock_verify_token, mock_validate_cves, mock_generate_task, mock_query_user_hosts, mock_cache
    ):
        mock_validate_cves.return_value = True
        mock_generate_task.return_value = SUCCEED, {"task_id": "aa"}
        mock_query_user_hosts.return_value = [
            {"host_id": "4", "host_ip": "127.0.0.1", "host_name": "host1"}
        ]
        mock_cache.location_cluster = {"cluster_id": "mock_cluster"}
        mock_args = {
            "task_name": "cve fix",
            "description": "fix",
            "accepted": False,
            "takeover": False,
            "info": [
                {
                    "cve_id": "CVE-2022-3736",
                    "host_info": [{"host_id": "4"}],
                }
            ],
        }
        response = client.post(VUL_TASK_CVE_FIX_GENERATE, json=mock_args, headers=header_with_token).json
        self.assertEqual(response['label'], SUCCEED)
        self.assertEqual(response.get("data", dict())['task_id'], "aa")


class VulExecuteTaskTestCase(unittest.TestCase):
    def test_handle_should_return_error_when_request_method_is_wrong(self):
        args = {}
        response = client.get(VUL_TASK_EXECUTE, json=args).json
        self.assertEqual(response.get("message"), 'The method is not allowed for the requested URL.')

    def test_handle_should_return_param_error_when_input_wrong_param(self):
        args = {"task_id": 2}
        response = client.post(VUL_TASK_EXECUTE, json=args, headers=header_with_token).json
        self.assertEqual(response['label'], PARAM_ERROR)

    @mock.patch.object(BaseResponse, 'verify_token', side_effect=fake_verify_token)
    @mock.patch.object(TaskProxy, '_create_session',
                       side_effect=DatabaseConnectionFailed("mock connect error"))
    def test_handle_should_return_connect_error_when_database_error(self, mock_session, mock_verify_token):
        response = client.post(VUL_TASK_EXECUTE, json={"task_id": "mock_task"}, headers=header_with_token).json
        self.assertEqual(response['label'], DATABASE_CONNECT_ERROR)

    @mock.patch.object(BaseResponse, 'verify_token', side_effect=fake_verify_token)
    @mock.patch('apollo.handler.task_handler.view.cache')
    @mock.patch.object(TaskProxy, 'check_task_status')
    @mock.patch.object(TaskProxy, 'get_task_type')
    def test_handle_should_return_repeat_error_when_task_repeat_execute(
        self, mock_get_task_type, mock_check_task_status, mock_cache, mock_verify_token
    ):
        mock_get_task_type.return_value = "cve fix"
        mock_check_task_status.return_value = False
        mock_cache.get_user_clusters.return_value = {"mock_cluster": {}}

        response = client.post(VUL_TASK_EXECUTE, json={"task_id": "mock_task"}, headers=header_with_token).json
        self.assertEqual(response['label'], REPEAT_TASK_EXECUTION)

    @mock.patch.object(CveFixManager, 'create_task')
    @mock.patch('apollo.handler.task_handler.view.CveFixTaskProxy')
    def test_handle_cve_fix_should_return_error_when_create_task_fail(self, mock_proxy, mock_create_task):
        mock_create_task.return_value = UNKNOWN_ERROR
        args = {"task_id": Mock(), "token": Mock()}
        res = getattr(VulExecuteTask, "_handle_cve_fix")(args)
        self.assertEqual(res, UNKNOWN_ERROR)

    @mock.patch.object(CveFixManager, 'pre_handle')
    @mock.patch.object(CveFixManager, 'create_task')
    @mock.patch('apollo.handler.task_handler.view.CveFixTaskProxy')
    def test_handle_cve_fix_should_return_update_error_when_pre_handle_fail(
        self, mock_proxy, mock_create_task, mock_pre_handle
    ):
        mock_create_task.return_value = SUCCEED
        mock_pre_handle.return_value = False
        args = {"task_id": Mock(), "token": Mock()}
        res = getattr(VulExecuteTask, "_handle_cve_fix")(args)
        self.assertEqual(res, DATABASE_UPDATE_ERROR)

    @mock.patch.object(CveFixManager, 'execute_task')
    @mock.patch.object(CveFixManager, 'pre_handle')
    @mock.patch.object(CveFixManager, 'create_task')
    @mock.patch('apollo.handler.task_handler.view.CveFixTaskProxy')
    def test_handle_cve_fix_should_return_succeed_when_all_is_right(
        self, mock_proxy, mock_create_task, mock_pre_handle, mock_execute
    ):
        mock_create_task.return_value = SUCCEED
        mock_pre_handle.return_value = True
        mock_execute.return_value = SUCCEED
        args = {"task_id": Mock(), "token": Mock()}
        res = getattr(VulExecuteTask, "_handle_cve_fix")(args)
        self.assertEqual(res, SUCCEED)


class VulCveFixTaskCallbackTestCase(unittest.TestCase):
    def test_handle_should_return_param_error_when_input_wrong_param(self):
        args = {"task_id": "", "host_id": "1", "cves": {"cve1": "fixed", "cve2": "x"}}
        response = client.post(VUL_TASK_CVE_FIX_CALLBACK, json=args, headers=header_with_token).json
        self.assertEqual(response['label'], PARAM_ERROR)
