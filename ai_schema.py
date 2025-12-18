AI_API_SPECS = [
    {
        "name": "health_check",
        "method": "GET",
        "path": "/health",
        "description": "健康检查，不需要认证，用于确认 API 是否存活。",
        "query_params": {},
        "body_schema": None,
    },
    {
        "name": "create_database",
        "method": "POST",
        "path": "/create",
        "description": "创建数据库，创建成功后自动给当前用户授予该库的 admin 权限。",
        "query_params": {},
        "body_schema": {
            "db_name": "字符串，数据库名称（必填，仅字母/数字/下划线）",
            "charset": "字符串，可选，默认 utf8mb4",
            "collation": "字符串，可选，默认 utf8mb4_unicode_ci",
        },
    },
    {
        "name": "list_databases",
        "method": "GET",
        "path": "/databases",
        "description": "列出所有非系统数据库，可以通过 details=true 获取详细信息。",
        "query_params": {
            "details": "可选，true/false，是否返回详细信息",
        },
        "body_schema": None,
    },
    {
        "name": "get_database_info",
        "method": "GET",
        "path": "/database/{db_name}/info",
        "description": "获取指定数据库的详细信息（字符集、大小、表数量等）。",
        "path_params": {
            "db_name": "数据库名称",
        },
        "query_params": {},
        "body_schema": None,
    },
    {
        "name": "delete_database",
        "method": "DELETE",
        "path": "/database/{db_name}",
        "description": "删除指定数据库，不能删除系统库。",
        "path_params": {
            "db_name": "数据库名称",
        },
        "query_params": {},
        "body_schema": None,
    },
    {
        "name": "list_tables",
        "method": "GET",
        "path": "/database/{db_name}/tables",
        "description": "列出指定数据库中的所有表。",
        "path_params": {
            "db_name": "数据库名称",
        },
        "query_params": {},
        "body_schema": None,
    },
    {
        "name": "create_table",
        "method": "POST",
        "path": "/database/{db_name}/table",
        "description": "在指定数据库中创建表。",
        "path_params": {
            "db_name": "数据库名称",
        },
        "query_params": {},
        "body_schema": {
            "table_name": "字符串，表名（必填）",
            "columns": "数组，必填。每个元素形如 {\"name\": 字段名, \"type\": 字段类型SQL文本, \"constraints\": 约束SQL文本}",
            "engine": "可选，默认 InnoDB",
            "charset": "可选，默认 utf8mb4",
        },
    },
    {
        "name": "insert_data",
        "method": "POST",
        "path": "/database/{db_name}/table/{table_name}/data",
        "description": "向指定表插入单条或多条记录。",
        "path_params": {
            "db_name": "数据库名称",
            "table_name": "表名称",
        },
        "query_params": {},
        "body_schema": {
            "single": {
                "data": {
                    "<column>": "字段值，字段名必须是表中存在的列名",
                }
            },
            "batch": {
                "data": [
                    {"<column>": "值"},
                    {"<column>": "值"}
                ]
            },
        },
    },
    {
        "name": "query_data",
        "method": "GET",
        "path": "/database/{db_name}/table/{table_name}/data",
        "description": "从指定表查询数据，支持分页、字段选择和简单 where 条件。",
        "path_params": {
            "db_name": "数据库名称",
            "table_name": "表名称",
        },
        "query_params": {
            "page": "页码，默认 1",
            "page_size": "每页条数，默认 20，最大 100",
            "fields": "返回的字段列表，用逗号分隔，如 id,name,email",
            "where": "SQL 片段形式的筛选条件，例如 `name` = '张三' AND age > 18",
            "order_by": "排序字段名",
            "order": "asc 或 desc，默认 asc",
        },
        "body_schema": None,
    },
    {
        "name": "ai_router",
        "method": "POST",
        "path": "/ai/router",
        "description": "根据输入的结构化 JSON（含任务描述）生成接口调用 plan，不会真正执行。",
        "query_params": {},
        "body_schema": {
            "任意": "任意 JSON，通常包含 task/db_name/table/record 等字段，由 AI 自行解析。",
        },
    },
    {
        "name": "ai_execute",
        "method": "POST",
        "path": "/ai/execute",
        "description": "根据输入 JSON 先生成 plan，再按当前用户权限实际执行 plan 中的所有接口调用，并返回结果。",
        "query_params": {},
        "body_schema": {
            "任意": "任意 JSON，通常包含 task/db_name/table/record/query 等字段。",
        },
    },
    {
        "name": "ai_nl_execute",
        "method": "POST",
        "path": "/ai/nl-execute",
        "description": "只输入自然语言 prompt，让 AI 结合当前用户可访问的数据库结构，自动规划并执行相关操作。",
        "query_params": {},
        "body_schema": {
            "prompt": "字符串，自然语言，例如“在 testdb 库的 users 表里插入一条 name=张三, age=18 的数据”。",
        },
    },
]


