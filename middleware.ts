import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { checkRateLimit } from './lib/bot-detection/rate-limit';
import { isBotUserAgent } from './lib/bot-detection/user-agent';
import { isHoneypotRoute } from './lib/bot-detection/honeypot';
import { supabase } from './lib/supabase';

async function logRequest(req: NextRequest, status: number, blocked: boolean, reason?: string) {
    const ip = (req as any).ip || req.headers.get('x-forwarded-for') || '127.0.0.1';
    const userAgent = req.headers.get('user-agent') || 'Unknown';

    try {
        await supabase.from('request_logs').insert({
            ip,
            method: req.method,
            path: req.nextUrl.pathname,
            status_code: status,
            user_agent: userAgent,
            country: (req as any).geo?.country || 'Unknown',
            blocked,
            block_reason: reason,
        });
    } catch (error) {
        console.error('Failed to log request to Supabase:', error);
    }
}

async function isIPBlocked(ip: string): Promise<boolean> {
    try {
        const { data } = await supabase
            .from('blocked_ips')
            .select('ip')
            .eq('ip', ip)
            .maybeSingle();
        return !!data;
    } catch (error) {
        console.error('Error checking blocked IPs:', error);
        return false;
    }
}

export async function middleware(request: NextRequest) {
    const ip = (request as any).ip || request.headers.get('x-forwarded-for') || '127.0.0.1';

    // -1. Blacklisted IPs check
    if (await isIPBlocked(ip)) {
        console.log(`[Middleware] Blocked Blacklisted IP: ${ip}`);
        return new NextResponse(JSON.stringify({ error: 'IP Blacklisted' }), { status: 403, headers: { 'content-type': 'application/json' } });
    }

    // 0. Honeypot / Trap Routes
    if (isHoneypotRoute(request)) {
        console.log(`[Middleware] Honeypot Triggered: ${request.nextUrl.pathname} by ${(request as any).ip}`);
        // Async logging
        logRequest(request, 403, true, 'Honeypot');
        // Immediately block and maybe ban IP (simulated)
        return new NextResponse(JSON.stringify({ error: 'Access Denied' }), { status: 403, headers: { 'content-type': 'application/json' } });
    }

    // 1. Bot Detection via User-Agent
    if (isBotUserAgent(request)) {
        console.log(`[Middleware] Blocked Bot UA: ${request.headers.get('user-agent')}`);
        logRequest(request, 403, true, 'Bot User-Agent');
        // You might want to allow some bots (e.g., Googlebot) in a real app
        // For this demo, we mark them.
        return new NextResponse(JSON.stringify({ error: 'Bot detected' }), { status: 403, headers: { 'content-type': 'application/json' } });
    }

    // 2. Rate Limiting
    const rateLimitStatus = checkRateLimit(request);
    if (!rateLimitStatus.success) {
        console.log(`[Middleware] Rate Limit Exceeded for IP: ${(request as any).ip}`);
        logRequest(request, 429, true, 'Rate Limit');
        return new NextResponse(JSON.stringify({ error: 'Too many requests' }), { status: 429, headers: { 'content-type': 'application/json' } });
    }

    // 3. Header Analysis (Simple)
    // Suspicious if missing Accept-Language or other standard headers
    if (!request.headers.get('accept-language') && !request.headers.get('user-agent')?.includes('Postman')) {
        // Low confidence signal
    }

    // Log allowed request (maybe sample this in production)
    logRequest(request, 200, false);

    const response = NextResponse.next();
    // Add custom headers for debugging
    response.headers.set('X-Bot-Score', '0'); // Placeholder

    return response;
}

export const config = {
    matcher: [
        /*
         * Match all request paths except for the ones starting with:
         * - api (API routes)
         * - _next/static (static files)
         * - _next/image (image optimization files)
         * - favicon.ico (favicon file)
         */
        '/((?!api|_next/static|_next/image|favicon.ico).*)',
    ],
};
