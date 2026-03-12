<?php declare(strict_types=1);

namespace Lohres\JwtHelper\Tests;

use DateInterval;
use DateTimeImmutable;
use Lohres\JwtHelper\JwtHelper;
use PHPUnit\Framework\TestCase;
use RuntimeException;

final class JwtHelperTest extends TestCase
{
    private const string TEST_SECRET = '0123456789abcdef0123456789abcdef';
    private string $tmpDir;

    protected function setUp(): void
    {
        $this->tmpDir = sys_get_temp_dir() . '/jwt-helper-test-' . bin2hex(random_bytes(8));
        mkdir($this->tmpDir, 0777, true);
        file_put_contents($this->tmpDir . '/test-app.cache', json_encode([
            'kty' => 'oct',
            'k' => $this->base64UrlEncode(self::TEST_SECRET),
        ], JSON_THROW_ON_ERROR));
    }

    protected function tearDown(): void
    {
        @unlink($this->tmpDir . '/test-app.cache');
        @rmdir($this->tmpDir);
    }

    public function testAcceptsValidToken(): void
    {
        $helper = new JwtHelper([
            JwtHelper::APP_NAME => 'test-app',
            JwtHelper::KEYS_PATH => $this->tmpDir,
        ]);

        $token = $this->createToken(self::TEST_SECRET, [
            'iss' => 'issuer',
            'sub' => 'user-1',
            'aud' => ['test-app'],
            'iat' => time() - 5,
            'nbf' => time() - 5,
            'exp' => time() + 300,
        ]);

        $claims = $helper->checkToken($token);

        self::assertSame('user-1', $claims['sub']);
    }

    public function testRejectsWrongAlgorithm(): void
    {
        $helper = new JwtHelper([
            JwtHelper::APP_NAME => 'test-app',
            JwtHelper::KEYS_PATH => $this->tmpDir,
        ]);

        $token = $this->createToken(self::TEST_SECRET, [
            'iss' => 'issuer',
            'sub' => 'user-1',
            'aud' => ['test-app'],
            'iat' => time() - 5,
            'nbf' => time() - 5,
            'exp' => time() + 300,
        ], 'HS512');

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Forbidden');

        $helper->checkToken($token);
    }

    public function testRejectsWrongAudience(): void
    {
        $helper = new JwtHelper([
            JwtHelper::APP_NAME => 'test-app',
            JwtHelper::KEYS_PATH => $this->tmpDir,
        ]);

        $token = $this->createToken(self::TEST_SECRET, [
            'iss' => 'issuer',
            'sub' => 'user-1',
            'aud' => ['another-app'],
            'iat' => time() - 5,
            'nbf' => time() - 5,
            'exp' => time() + 300,
        ]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Forbidden');

        $helper->checkToken($token);
    }

    public function testRejectsExpiredToken(): void
    {
        $helper = new JwtHelper([
            JwtHelper::APP_NAME => 'test-app',
            JwtHelper::KEYS_PATH => $this->tmpDir,
        ]);

        $token = $this->createToken(self::TEST_SECRET, [
            'iss' => 'issuer',
            'sub' => 'user-1',
            'aud' => ['test-app'],
            'iat' => (new DateTimeImmutable())->sub(new DateInterval('PT10M'))->getTimestamp(),
            'nbf' => (new DateTimeImmutable())->sub(new DateInterval('PT10M'))->getTimestamp(),
            'exp' => (new DateTimeImmutable())->sub(new DateInterval('PT5M'))->getTimestamp(),
        ]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Forbidden');

        $helper->checkToken($token);
    }

    public function testFailsWhenKeyFileIsMissing(): void
    {
        @unlink($this->tmpDir . '/test-app.cache');

        $helper = new JwtHelper([
            JwtHelper::APP_NAME => 'test-app',
            JwtHelper::KEYS_PATH => $this->tmpDir,
        ]);

        $token = $this->createToken(self::TEST_SECRET, [
            'iss' => 'issuer',
            'sub' => 'user-1',
            'aud' => ['test-app'],
            'iat' => time() - 5,
            'nbf' => time() - 5,
            'exp' => time() + 300,
        ]);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('jwt key file not found');

        $helper->checkToken($token);
    }

    private function createToken(string $secret, array $claims, string $alg = 'HS256'): string
    {
        $header = ['alg' => $alg, 'typ' => 'JWT'];
        $encodedHeader = $this->base64UrlEncode(json_encode($header, JSON_THROW_ON_ERROR));
        $encodedPayload = $this->base64UrlEncode(json_encode($claims, JSON_THROW_ON_ERROR));
        $signature = hash_hmac('sha256', $encodedHeader . '.' . $encodedPayload, $secret, true);

        return $encodedHeader . '.' . $encodedPayload . '.' . $this->base64UrlEncode($signature);
    }

    private function base64UrlEncode(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
