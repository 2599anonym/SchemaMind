"""Bounded JSON chat client for Qwen and DeepSeek OpenAI-compatible endpoints."""
import json
import os
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


class DetectionError(RuntimeError):
    pass


class Detector:
    def __init__(self, bg='', *, provider=None, model=None, api_key=None, base_url=None,
                 max_attempts=3, timeout=60, retry_delay=1, transport=None):
        self.bg = bg
        self.provider = provider or os.getenv('SCHEMAMIND_PROVIDER', 'qwen')
        defaults = {
            'qwen': ('qwen-turbo-2025-07-15', 'DASHSCOPE_API_KEY',
                     'https://dashscope.aliyuncs.com/compatible-mode/v1'),
            'deepseek': ('deepseek-v3.1', 'DEEPSEEK_API_KEY', 'https://api.deepseek.com'),
        }
        if self.provider not in defaults:
            raise ValueError('Provider must be qwen or deepseek')
        default_model, key_env, default_base = defaults[self.provider]
        self.model = model or os.getenv('SCHEMAMIND_MODEL', default_model)
        self.api_key = api_key or os.getenv(key_env)
        self.base_url = (base_url or os.getenv('SCHEMAMIND_API_BASE', default_base)).rstrip('/')
        if not self.api_key:
            raise ValueError(f'Set {key_env}; API keys are never stored in source files')
        if type(max_attempts) is not int or max_attempts < 1 or timeout <= 0 or retry_delay < 0:
            raise ValueError('Invalid request attempt/timeout/retry configuration')
        self.max_attempts, self.timeout, self.retry_delay = max_attempts, timeout, retry_delay
        self.transport = transport or self._post
        self.calls = []
        self.last_error = None

    @property
    def metadata(self):
        return {'provider': self.provider, 'requested_model': self.model,
                'base_url': self.base_url, 'max_attempts_per_detection': self.max_attempts,
                'calls': list(self.calls)}

    def _post(self, payload):
        request = Request(self.base_url + '/chat/completions',
                          data=json.dumps(payload).encode('utf-8'),
                          headers={'Authorization': 'Bearer ' + self.api_key,
                                   'Content-Type': 'application/json'}, method='POST')
        with urlopen(request, timeout=self.timeout) as response:
            return json.load(response)

    @staticmethod
    def is_json(text):
        if not isinstance(text, str):
            raise ValueError('Response content must be text')
        text = text.strip()
        if text.startswith('```') and text.endswith('```'):
            lines = text.splitlines()
            if lines[0].strip().lower() not in ('```', '```json'):
                raise ValueError('Unexpected fenced response format')
            text = '\n'.join(lines[1:-1])
        value = json.loads(text)
        if not isinstance(value, dict):
            raise ValueError('Response must be a JSON object')
        return value

    def detect(self, prompt, conversation_history=None, validator=None):
        messages = ([{'role': 'system', 'content': self.bg}] if self.bg else [])
        messages += list(conversation_history or []) + [{'role': 'user', 'content': prompt}]
        self.last_error = None
        for attempt in range(self.max_attempts):
            record = {'requested_model': self.model, 'attempt': attempt + 1,
                      'status': 'failed', 'usage': None}
            self.calls.append(record)
            try:
                response = self.transport({'model': self.model, 'messages': messages,
                                           'response_format': {'type': 'json_object'},
                                           'max_tokens': 2048, 'stream': False})
                if not isinstance(response, dict):
                    raise ValueError('API response must be an object')
                record['usage'] = response.get('usage')
                record['returned_model'] = response.get('model')
                choice = response['choices'][0]
                message = choice['message']
                if not isinstance(message, dict):
                    raise ValueError('Assistant message must be an object')
                if choice.get('finish_reason') != 'stop':
                    raise ValueError('Response did not finish normally; truncated output is invalid')
                value = self.is_json(message.get('content'))
                if validator:
                    validator(value)
                record['status'] = 'ok'
                return value, {'role': 'assistant', 'content': message['content']}
            except HTTPError as error:
                self.last_error = f'HTTP {error.code}'
                record['error'] = self.last_error
                error.close()
                if error.code not in (408, 429) and error.code < 500:
                    break  # Invalid credentials/model must not be retried or silently substituted.
            except (ValueError, KeyError, IndexError, TypeError, URLError, TimeoutError, OSError) as error:
                self.last_error = f'{type(error).__name__}: {error}'
                record['error'] = self.last_error
            if attempt + 1 < self.max_attempts:
                time.sleep(self.retry_delay)
        raise DetectionError(f'Detection failed: {self.last_error}')
