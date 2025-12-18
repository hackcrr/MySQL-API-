import os
import json
import logging
from typing import Any, Dict, List, Tuple

import requests
from flask import current_app


logger = logging.getLogger(__name__)

AI_API_URL = "https://open.bigmodel.cn/api/paas/v4/chat/completions"
AI_MODEL = "GLM-4-FlashX"
AI_API_KEY_ENV = "ZHIPU_API_KEY"


class AiRouterError(Exception):
    """AI 路由相关错误"""


def get_ai_api_key() -> str:
    """从环境变量中获取大模型 API Key"""
    api_key = os.getenv(AI_API_KEY_ENV)
    if not api_key:
        raise AiRouterError(f"未配置大模型 API 密钥，请在环境变量 {AI_API_KEY_ENV} 中设置。")
    return api_key


def build_router_instruction() -> str:
    """
    构造系统提示词，告诉大模型如何根据用户 JSON 生成调用计划。
    注意：这里只生成“调用方案”，不真正执行请求。
    """
    return (
        "你是一个专门为 Database API 服务做路由规划的助手。\n"
        "用户会发送一个 JSON 请求体，描述他想对数据库做的操作（例如创建数据库、创建表、导入数据、备份、查询等）。\n"
        "你的任务是：只根据这个 JSON，分析应该调用哪些后端 HTTP 接口，以及每个接口的 HTTP 方法、路径和参数。\n"
        "请严格按下面的 JSON 结构返回，不要输出多余文字：\n"
        "{\n"
        '  "actions": [\n'
        "    {\n"
        '      "description": "对该操作的自然语言解释",\n'
        '      "method": "GET/POST/DELETE/PUT 之一",\n'
        '      "path": "要调用的后端接口路径，例如 /create 或 /database/{db_name}/tables",\n'
        '      "params": { "用于 URL 查询参数的键值对（可为空对象）" },\n'
        '      "body": { "用于 HTTP 请求体 JSON 的键值对（可为空对象）" }\n'
        "    }\n"
        "  ],\n"
        '  "comment": "对整体方案的简要说明"\n'
        "}\n"
        "要求：\n"
        "1. 只输出上述 JSON，不能输出任何解释性文本。\n"
        "2. 如果用户的 JSON 无法映射到任何已知接口，请返回 actions 为空数组，并在 comment 里说明原因。\n"
        "3. 尽量使用以下常见接口路径（示例）：\n"
        "   - POST /create                  创建数据库\n"
        "   - GET  /databases               列出数据库\n"
        "   - GET  /database/{db_name}/info 查询数据库信息\n"
        "   - DELETE /database/{db_name}    删除数据库\n"
        "   - GET  /database/{db_name}/tables            列出表\n"
        "   - POST /database/{db_name}/table             创建表\n"
        "   - POST /database/{db_name}/table/{table}/insert   插入数据\n"
        "   - POST /database/{db_name}/table/{table}/query    查询数据\n"
        "   - POST /database/{db_name}/export             导出数据\n"
        "   - POST /database/{db_name}/import             导入数据\n"
        "   - POST /database/{db_name}/backup             备份数据库\n"
        "   - GET  /database/{db_name}/backups            列出备份\n"
        "   - 以及其他你根据名字能合理推断的接口。\n"
    )


def call_ai_router(user_payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    调用 GLM-4-FlashX，根据用户 JSON 生成一个“接口调用方案”。

    :param user_payload: 任意 JSON，可由上层接口直接传入 request.get_json() 的结果
    :return: 统一结构的结果字典：
             {
               "success": true/false,
               "model": "...",
               "plan": {...},          # 大模型返回并解析后的 JSON 方案
               "raw_content": "..."    # 原始 content 字符串（便于调试）
             }
    """
    api_key = get_ai_api_key()

    system_prompt = build_router_instruction()

    # 把用户原始 JSON 也作为 JSON 字符串发送给大模型，方便它解析
    user_message_obj = {
        "hint": "下面是用户发送到后端的原始 JSON 请求体，请根据它设计调用方案。",
        "user_json": user_payload,
    }
    user_message_text = json.dumps(user_message_obj, ensure_ascii=False, indent=2)

    payload = {
        "model": AI_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message_text},
        ],
        "temperature": 0.3,
        "stream": False,
        "do_sample": False,
        # 官方示例使用 text，这里要求模型输出严格 JSON
        "response_format": {"type": "text"},
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        resp = requests.post(
            AI_API_URL,
            headers=headers,
            json=payload,
            timeout=20,
        )
    except requests.RequestException as e:
        logger.error("调用大模型接口失败: %s", e)
        return {
            "success": False,
            "error": f"调用大模型接口失败: {e}",
        }

    if resp.status_code != 200:
        logger.error("大模型接口返回非 200 状态码: %s - %s", resp.status_code, resp.text)
        return {
            "success": False,
            "error": f"大模型接口错误: HTTP {resp.status_code}",
            "detail": resp.text[:2000],
        }

    try:
        data = resp.json()
    except ValueError:
        logger.error("解析大模型响应 JSON 失败: %s", resp.text[:1000])
        return {
            "success": False,
            "error": "无法解析大模型响应为 JSON",
            "detail": resp.text[:1000],
        }

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as e:
        logger.error("大模型响应结构异常: %s", e)
        return {
            "success": False,
            "error": "大模型响应结构异常",
            "detail": data,
        }

    plan: Dict[str, Any]
    try:
        plan = json.loads(content)
    except json.JSONDecodeError:
        # 如果模型没有完全遵守 JSON 要求，则把原始文本包一下返回
        logger.warning("大模型返回的内容不是严格 JSON，将以 raw_content 形式返回。")
        plan = {"actions": [], "comment": "模型未返回有效 JSON 方案，请查看 raw_content 手动解析。"}

    return {
        "success": True,
        "model": data.get("model"),
        "plan": plan,
        "raw_content": content,
    }


def build_nl_router_instruction() -> str:
    """
    针对“纯自然语言”入口的系统提示词。
    会额外告诉模型：会提供当前用户可访问的数据库/表结构作为 db_context。
    """
    return (
        "你是一个专门为 Database API 服务做路由规划和操作决策的助手。\n"
        "用户只会提供一段自然语言，描述他想对数据库做什么（例如：创建数据库和表、插入/更新数据、查询数据、导出、备份等）。\n"
        "你还会拿到一个 db_context，它是当前用户有权限访问的数据库和表结构信息（JSON 形式）。\n"
        "你的任务：\n"
        "1. 仔细阅读用户的自然语言需求（prompt）和 db_context。\n"
        "2. 只在用户有权限访问的库和表范围内，规划需要调用的后端 HTTP 接口。\n"
        "3. 严格按下面的 JSON 结构返回调用计划，不要输出多余文字：\n"
        "{\n"
        '  "actions": [\n'
        "    {\n"
        '      "description": "对该操作的自然语言解释",\n'
        '      "method": "GET/POST/DELETE/PUT 之一",\n'
        '      "path": "要调用的后端接口路径，例如 /create 或 /database/{db_name}/table/{table}/data",\n'
        '      "params": { "用于 URL 查询参数或路径变量的键值对（可为空）" },\n'
        '      "body": { "用于 HTTP 请求体 JSON 的键值对（可为空）" }\n'
        "    }\n"
        "  ],\n"
        '  "comment": "对整体方案的简要说明"\n'
        "}\n"
        "补充要求：\n"
        "1. 只输出上述 JSON，不能输出任何解释性文本。\n"
        "2. 如果 db_context 中没有提到某个库/表，即视为用户无权访问，请不要在 actions 中使用它。\n"
        "3. 涉及插入/更新数据时，尽量根据 db_context 中的字段名来生成正确的 JSON 结构。\n"
        "4. 如果需求含糊不清或 db_context 信息不够，请在 comment 中说明你做了哪些假设。\n"
    )


def call_ai_nl_router(prompt: str, user_context: Dict[str, Any]) -> Dict[str, Any]:
    """
    针对“只输入自然语言”的入口：
    - prompt: 用户的自然语言请求
    - user_context: 当前用户可访问的数据库/表结构等上下文（由后端构建）
    返回结构与 call_ai_router 基本一致。
    """
    api_key = get_ai_api_key()

    system_prompt = build_nl_router_instruction()

    user_message_obj = {
        "prompt": prompt,
        "db_context": user_context,
    }
    user_message_text = json.dumps(user_message_obj, ensure_ascii=False, indent=2)

    payload = {
        "model": AI_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message_text},
        ],
        "temperature": 0.3,
        "stream": False,
        "do_sample": False,
        "response_format": {"type": "text"},
    }

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }

    try:
        resp = requests.post(
            AI_API_URL,
            headers=headers,
            json=payload,
            timeout=25,
        )
    except requests.RequestException as e:
        logger.error("调用大模型接口失败: %s", e)
        return {
            "success": False,
            "error": f"调用大模型接口失败: {e}",
        }

    if resp.status_code != 200:
        logger.error("大模型接口返回非 200 状态码: %s - %s", resp.status_code, resp.text)
        return {
            "success": False,
            "error": f"大模型接口错误: HTTP {resp.status_code}",
            "detail": resp.text[:2000],
        }

    try:
        data = resp.json()
    except ValueError:
        logger.error("解析大模型响应 JSON 失败: %s", resp.text[:1000])
        return {
            "success": False,
            "error": "无法解析大模型响应为 JSON",
            "detail": resp.text[:1000],
        }

    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError) as e:
        logger.error("大模型响应结构异常: %s", e)
        return {
            "success": False,
            "error": "大模型响应结构异常",
            "detail": data,
        }

    try:
        plan = json.loads(content)
    except json.JSONDecodeError:
        logger.warning("大模型返回的内容不是严格 JSON，将以 raw_content 形式返回。")
        plan = {"actions": [], "comment": "模型未返回有效 JSON 方案，请查看 raw_content 手动解析。"}

    return {
        "success": True,
        "model": data.get("model"),
        "plan": plan,
        "raw_content": content,
    }


def _format_path(path_template: str, params: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """
    用 params 中的值格式化路径中的占位符，例如 /database/{db_name}/table。
    返回 (格式化后的路径, 剩余未作为占位符使用的参数)。
    """
    if not params:
        return path_template, {}

    used_keys: List[str] = []
    formatted_path = path_template

    # 简单替换 {key} 占位符
    for key, value in params.items():
        placeholder = "{" + key + "}"
        if placeholder in formatted_path:
            formatted_path = formatted_path.replace(placeholder, str(value))
            used_keys.append(key)

    remaining_params = {k: v for k, v in params.items() if k not in used_keys}
    return formatted_path, remaining_params


def execute_plan(plan: Dict[str, Any], auth_header: str) -> Dict[str, Any]:
    """
    根据 AI 的 plan 执行实际的 HTTP 接口调用。

    为了复用原有的权限校验逻辑，这里使用 Flask 的 test_client，
    每个 action 都会以“真实 HTTP 请求”的方式调用当前服务，
    并携带用户原始的 Authorization 头。

    :param plan: call_ai_router 返回的 plan 字段（包含 actions 列表）
    :param auth_header: 原始请求中的 Authorization 头内容
    """
    actions = plan.get("actions") or []

    if not actions:
        return {
            "success": True,
            "executed": [],
            "comment": plan.get("comment", "没有可执行的操作"),
        }

    app = current_app
    results: List[Dict[str, Any]] = []

    with app.test_client() as client:
        for idx, action in enumerate(actions):
            description = action.get("description", f"action_{idx}")
            method = (action.get("method") or "GET").upper()
            path_template = action.get("path") or "/"
            params = action.get("params") or {}
            body = action.get("body") or {}

            # 1. 处理路径占位符
            try:
                path, remaining_params = _format_path(path_template, params)
            except Exception as e:
                logger.error("格式化路径失败: %s", e)
                results.append(
                    {
                        "index": idx,
                        "description": description,
                        "path_template": path_template,
                        "error": f"格式化路径失败: {e}",
                        "ok": False,
                    }
                )
                continue

            # 2. 组装查询参数 & body
            query_params: Dict[str, Any] = {}
            json_body: Dict[str, Any] = {}

            if method in ("GET", "DELETE"):
                # GET/DELETE：优先把剩余参数放到查询串
                query_params = remaining_params.copy()
                json_body = body or {}

                # 针对查询接口做兼容：AI 可能把筛选条件直接放在 params 里，如 {"name": "王五"}
                if (
                    method == "GET"
                    and path.startswith("/database/")
                    and "/table/" in path
                    and path.endswith("/data")
                ):
                    # 情况1：AI 用 filter/condition 之类的字段直接给 where 语句
                    if "where" not in query_params:
                        for special_key in ("where", "filter", "condition"):
                            if special_key in query_params:
                                query_params["where"] = str(query_params.pop(special_key))
                                break

                    # 情况2：AI 把筛选条件直接放成普通字段，如 {"name": "王五"}
                    if "where" not in query_params:
                        known_keys = {"page", "page_size", "fields", "where", "order_by", "order"}
                        filter_items = {
                            k: v for k, v in list(query_params.items()) if k not in known_keys
                        }
                        if filter_items:
                            parts = []
                            for k, v in filter_items.items():
                                # 简单构造等号条件：`field` = value
                                if isinstance(v, (int, float)):
                                    value_sql = str(v)
                                else:
                                    # 统一当成字符串处理，做个简单转义
                                    v_str = str(v).replace("'", "''")
                                    value_sql = f"'{v_str}'"
                                parts.append(f"`{k}` = {value_sql}")
                                # 这些字段不再作为独立查询参数传递
                                query_params.pop(k, None)
                            if parts:
                                query_params["where"] = " AND ".join(parts)
            else:
                # POST/PUT/PATCH：把 params 和 body 合并成 JSON（方便 /create 等接口）
                json_body = {**remaining_params, **body}

                # 针对“创建数据库”做兼容：AI 可能用 POST /database 并提供 name，而不是使用 /create
                if path == "/database":
                    # 统一改写为 /create
                    path = "/create"
                    # 期望字段为 db_name，兼容 name/db_name 两种
                    if isinstance(json_body, dict):
                        if "db_name" not in json_body:
                            if "name" in json_body:
                                json_body["db_name"] = json_body.pop("name")

                # 针对创建表接口做一点兼容转换：如果 AI 给的是 name，则映射为 table_name
                if (
                    path.startswith("/database/")
                    and path.endswith("/table")
                    and isinstance(json_body, dict)
                    and "table_name" not in json_body
                    and "name" in json_body
                ):
                    json_body["table_name"] = json_body.pop("name")

                # 针对插入数据接口做兼容：AI 可能用 /insert 且直接给字段
                if (
                    path.startswith("/database/")
                    and "/table/" in path
                    and path.endswith("/insert")
                ):
                    # 重写为真实接口路径 /data
                    path = path[: -len("/insert")] + "/data"

                # 针对 /data 插入/更新接口：如果没有 data 包裹且 body 像是一条记录，则自动包一层
                if (
                    path.startswith("/database/")
                    and "/table/" in path
                    and path.endswith("/data")
                    and isinstance(json_body, dict)
                    and json_body
                    and "data" not in json_body
                ):
                    json_body = {"data": json_body}

            headers = {}
            if auth_header:
                headers["Authorization"] = auth_header
            headers["Content-Type"] = "application/json"

            try:
                resp = client.open(
                    path,
                    method=method,
                    headers=headers,
                    query_string=query_params,
                    json=json_body if json_body else None,
                )
            except Exception as e:
                logger.error("执行内部请求失败: %s", e)
                results.append(
                    {
                        "index": idx,
                        "description": description,
                        "method": method,
                        "path": path,
                        "error": f"执行内部请求失败: {e}",
                        "ok": False,
                    }
                )
                continue

            # 尝试解析 JSON 响应
            resp_json: Any
            try:
                resp_json = resp.get_json()
            except Exception:
                resp_json = resp.data.decode("utf-8", errors="ignore")[:2000]

            results.append(
                {
                    "index": idx,
                    "description": description,
                    "method": method,
                    "path": path,
                    "status_code": resp.status_code,
                    "ok": 200 <= resp.status_code < 300,
                    "response": resp_json,
                }
            )

    # 汇总一下是否全部成功
    all_ok = all(item.get("ok") for item in results)

    return {
        "success": all_ok,
        "executed": results,
        "comment": plan.get("comment"),
    }

