import { prisma } from '@/lib/prisma';

export async function GET() {
  const reports = await prisma.$queryRaw`
    SELECT r.id, r.url, r.text_content AS textContent, p.overall_score, p.verdict, r.created_at
    FROM "Report" r
    LEFT JOIN LATERAL (
      SELECT overall_score, verdict FROM "Prediction" WHERE report_id = r.id ORDER BY created_at DESC LIMIT 1
    ) p ON true
    ORDER BY r.created_at DESC
    LIMIT 50
  `;
  return new Response(JSON.stringify({ ok:true, reports }), { headers: { 'Content-Type':'application/json' }});
}
