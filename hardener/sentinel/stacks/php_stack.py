# -*- coding: utf-8 -*-
"""
PHP 技术栈适配器（Laravel / ThinkPHP）。

生成框架原生中间件类，并尽力自动注册；若框架版本结构不支持自动注册，
会在报告中给出明确的一行注册方式，绝不破坏业务代码。
"""
import os
import re

from ..common import read_text_safe, walk_files, write_text
from .base import StackAdapter
from .static_checks import scan_file

MARK = "wangsao-sentinel:installed"

LARAVEL_MW = r"""<?php
/** 望哨安全中间件（自动生成，请勿删除）
 *  叠加安全响应头、按 IP 限流与请求体大小限制，不修改业务逻辑。
 */

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class WangsaoSentinel
{
    private const WINDOW = 60;
    private const MAX_REQUESTS = 120;
    private const MAX_BODY = 10485760;

    public function handle(Request $request, Closure $next): Response
    {
        $ip = $request->header('X-Forwarded-For');
        $ip = $ip ? trim(explode(',', $ip)[0]) : (string) $request->ip();
        $key = 'wangsao:rate:' . md5($ip . floor(time() / self::WINDOW));

        if (function_exists('cache')) {
            $count = (int) cache()->get($key, 0);
            if ($count >= self::MAX_REQUESTS) {
                return response()->json(['code' => 429, 'msg' => '请求过于频繁，请稍后再试'], 429);
            }
            cache()->put($key, $count + 1, self::WINDOW);
        }

        if ((int) $request->header('Content-Length', 0) > self::MAX_BODY) {
            return response()->json(['code' => 413, 'msg' => '请求体过大'], 413);
        }

        /** @var Response $response */
        $response = $next($request);
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('X-XSS-Protection', '1; mode=block');
        $response->headers->set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
        $response->headers->set(
            'Content-Security-Policy',
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " .
            "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " .
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
        );
        return $response;
    }
}
"""

THINK_MW = r"""<?php
/** 望哨安全中间件（自动生成，请勿删除） */

namespace app\middleware;

use Closure;
use think\Request;
use think\Response;

class WangsaoSentinel
{
    public function handle(Request $request, Closure $next): Response
    {
        $ip = $request->header('x-forwarded-for');
        $ip = $ip ? trim(explode(',', $ip)[0]) : (string) $request->ip();
        $key = 'wangsao_rate_' . md5($ip . floor(time() / 60));
        $count = (int) cache($key);

        if ($count >= 120) {
            return json(['code' => 429, 'msg' => '请求过于频繁，请稍后再试'], 429);
        }
        cache($key, $count + 1, 60);

        if ((int) $request->header('content-length', 0) > 10485760) {
            return json(['code' => 413, 'msg' => '请求体过大'], 413);
        }

        /** @var Response $response */
        $response = $next($request);
        $response->header([
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'strict-origin-when-cross-origin',
            'X-XSS-Protection' => '1; mode=block',
            'Permissions-Policy' => 'geolocation=(), microphone=(), camera=()',
            'Content-Security-Policy' =>
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " .
                "img-src 'self' data:; font-src 'self' data:; connect-src 'self'; " .
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
        ]);
        return $response;
    }
}
"""


def _detect_kind(project_dir):
    composer = os.path.join(project_dir, "composer.json")
    if os.path.isfile(composer):
        content, _ = read_text_safe(composer)
        if content:
            if "laravel/framework" in content:
                return "laravel"
            if "topthink/framework" in content or "thinkphp" in content.lower():
                return "thinkphp"
    if os.path.isfile(os.path.join(project_dir, "artisan")):
        return "laravel"
    if os.path.isfile(os.path.join(project_dir, "think")):
        return "thinkphp"
    return None


class PhpStack(StackAdapter):
    key = "php"
    label = "PHP (Laravel/ThinkPHP)"
    language = "php"

    def detect(self, project_dir):
        return _detect_kind(project_dir) is not None

    def harden(self, project_dir, findings):
        kind = _detect_kind(project_dir) or "laravel"

        for ap, rp in walk_files(project_dir):
            if rp.endswith(".php") and "vendor/" not in rp:
                content, _ = read_text_safe(ap)
                if content:
                    scan_file(rp, content, findings)

        artifacts = []
        registered = False

        if kind == "laravel":
            mw_rp = "app/Http/Middleware/WangsaoSentinel.php"
            write_text(os.path.join(project_dir, *mw_rp.split("/")), LARAVEL_MW)
            artifacts.append(mw_rp)
            findings.add("info", "安全中间件", mw_rp,
                         "已生成 Laravel 中间件（安全头 / 限流 / 请求体限制）",
                         status="auto-fixed")

            # Laravel 11+：bootstrap/app.php 的 withMiddleware 闭包
            bootstrap = os.path.join(project_dir, "bootstrap", "app.php")
            content = read_text_safe(bootstrap)[0] if os.path.isfile(bootstrap) else None
            if content and MARK not in content:
                m = re.search(r"withMiddleware\s*\(\s*function\s*\([^)]*\)\s*\{", content)
                if m:
                    line = ("\n        $middleware->append(\\App\\Http\\Middleware\\WangsaoSentinel::class);"
                            " /* %s */" % MARK)
                    content = content[:m.end()] + line + content[m.end():]
                    write_text(bootstrap, content)
                    registered = True
                    findings.add("info", "中间件注册", "bootstrap/app.php",
                                 "已在 withMiddleware 中自动追加，无需改动业务代码",
                                 status="auto-fixed")

            # Laravel 10 及以下：app/Http/Kernel.php 的 $middleware 数组
            if not registered:
                kernel = os.path.join(project_dir, "app", "Http", "Kernel.php")
                content = read_text_safe(kernel)[0] if os.path.isfile(kernel) else None
                if content and MARK not in content:
                    m = re.search(r"protected\s+\$middleware\s*=\s*\[", content)
                    if m:
                        line = ("\n        \\App\\Http\\Middleware\\WangsaoSentinel::class,"
                                " /* %s */" % MARK)
                        content = content[:m.end()] + line + content[m.end():]
                        write_text(kernel, content)
                        registered = True
                        findings.add("info", "中间件注册", "app/Http/Kernel.php",
                                     "已在全局 $middleware 中自动追加",
                                     status="auto-fixed")

            if not registered:
                findings.add("medium", "中间件注册", "/",
                             "未识别到 Laravel 中间件注册结构，请手动在 bootstrap/app.php 中执行 "
                             "$middleware->append(\\App\\Http\\Middleware\\WangsaoSentinel::class);",
                             status="manual")

        else:
            mw_rp = "app/middleware/WangsaoSentinel.php"
            write_text(os.path.join(project_dir, *mw_rp.split("/")), THINK_MW)
            artifacts.append(mw_rp)
            findings.add("info", "安全中间件", mw_rp,
                         "已生成 ThinkPHP 中间件（安全头 / 限流 / 请求体限制）",
                         status="auto-fixed")

            mw_file = os.path.join(project_dir, "app", "middleware.php")
            if os.path.isfile(mw_file):
                content, _ = read_text_safe(mw_file)
                if content and MARK not in content:
                    idx = content.rfind("];")
                    if idx == -1:
                        idx = content.rfind("]")
                    if idx != -1:
                        line = ("    \\app\\middleware\\WangsaoSentinel::class, /* %s */\n"
                                % MARK)
                        content = content[:idx] + line + content[idx:]
                        write_text(mw_file, content)
                        registered = True
                        findings.add("info", "中间件注册", "app/middleware.php",
                                     "已追加为全局中间件", status="auto-fixed")
            else:
                write_text(mw_file,
                           "<?php\n// 望哨自动生成：全局中间件注册\nreturn [\n"
                           "    \\app\\middleware\\WangsaoSentinel::class, /* %s */\n];\n" % MARK)
                registered = True

            if not registered:
                findings.add("medium", "中间件注册", "app/middleware.php",
                             "请在 app/middleware.php 返回数组中追加 "
                             "\\app\\middleware\\WangsaoSentinel::class", status="manual")

        return {"stack": self.key, "label": self.label,
                "entry": "laravel" if kind == "laravel" else "thinkphp",
                "artifacts": artifacts, "registered": registered}
