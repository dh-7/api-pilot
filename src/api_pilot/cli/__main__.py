"""支持 ``python -m api_pilot.cli`` 直接运行的模块入口。"""

from __future__ import annotations

from api_pilot.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
