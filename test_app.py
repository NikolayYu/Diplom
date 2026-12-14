import os
import tempfile
import unittest
from pathlib import Path

from main import create_app


class RegisterTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.database = str(Path(self.temp.name) / "test.sqlite3")
        self.app = create_app({"TESTING": True, "DATABASE": self.database})
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp.cleanup()

    def post(self, url, data):
        self.client.get('/')
        with self.client.session_transaction() as session:
            token = session['csrf_token']
        return self.client.post(url, data={**data, 'csrf_token': token})

    def test_persistence_finding_lifecycle_and_export(self):
        self.post('/components', data={'name': 'requests', 'version': '2.32.4', 'purl': 'pkg:pypi/requests@2.32.4'})
        self.post('/components/1/findings', data={'identifier': 'CVE-2026-25645', 'severity': 'medium', 'description': 'Test'})
        page = self.client.get('/components/1').get_data(as_text=True)
        self.assertIn('CVE-2026-25645', page)
        self.post('/findings/1/status', data={'status': 'resolved', 'resolution': ''})
        self.assertEqual(self.client.get('/api/export').json['findings'][0]['status'], 'open')
        self.post('/findings/1/status', data={'status': 'resolved', 'resolution': 'Обновлён пакет'})
        second = create_app({'TESTING': True, 'DATABASE': self.database}).test_client()
        data = second.get('/api/export').json
        self.assertEqual(data['components'][0]['name'], 'requests')
        self.assertEqual(data['findings'][0]['status'], 'resolved')
        self.assertEqual(data['findings'][0]['resolution'], 'Обновлён пакет')

    def test_input_validation_and_html_escaping(self):
        self.post('/components', data={'name': '<script>alert(1)</script>', 'version': '1'})
        page = self.client.get('/').get_data(as_text=True)
        self.assertNotIn('<script>alert(1)</script>', page)
        self.assertIn('&lt;script&gt;', page)
        self.post('/components', data={'name': 'bad', 'version': '1', 'purl': 'https://example.com'})
        self.assertEqual(len(self.client.get('/api/export').json['components']), 1)
        self.assertEqual(self.client.get('/components/999').status_code, 404)
        self.assertEqual(self.client.post('/components', data={}).status_code, 400)
        self.post('/components/1/findings', data={'identifier': 'X', 'severity': 'made-up'})
        self.assertEqual(self.client.get('/api/export').json['findings'], [])


if __name__ == '__main__':
    unittest.main()
