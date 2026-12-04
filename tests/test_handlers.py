import asyncio

from bot.handlers import on_error, _run_with_typing, register_handlers


class FakeApp:
    def __init__(self):
        self.handlers = []
        self.error_handlers = []

    def add_handler(self, handler):
        self.handlers.append(handler)

    def add_error_handler(self, handler):
        self.error_handlers.append(handler)


class FakeBot:
    def __init__(self):
        self.actions = []

    async def send_chat_action(self, chat_id, action):
        self.actions.append((chat_id, action))


class FakeContext:
    def __init__(self):
        self.application = type("App", (), {"bot": FakeBot()})()


def test_register_handlers_wires_every_handler():
    app = FakeApp()
    register_handlers(app)
    assert len(app.handlers) == 16
    assert app.error_handlers == [on_error]


def test_run_with_typing_returns_result_and_sends_actions():
    async def main():
        ctx = FakeContext()
        result = await _run_with_typing(ctx, 123, asyncio.sleep(0.05, result="ok"))
        assert result == "ok"
        assert ctx.application.bot.actions, "expected typing actions to be sent"

    asyncio.run(main())
