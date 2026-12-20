-- Apply after staff-and-notice-schema.sql. The old singleton is retained for rollback.
CREATE TABLE IF NOT EXISTS home_notice_pages (
  id INTEGER PRIMARY KEY CHECK (id BETWEEN 1 AND 4),
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  starts_on TEXT NOT NULL,
  ends_on TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  revision INTEGER NOT NULL,
  photo BLOB,
  link TEXT NOT NULL DEFAULT '' CHECK (link IN ('', 'order', 'support'))
);

INSERT INTO home_notice_pages (id, title, message, starts_on, ends_on, enabled, revision, photo)
SELECT id, title, message, starts_on, ends_on, enabled, revision, photo FROM home_notice WHERE id = 1
ON CONFLICT(id) DO NOTHING;

-- Editable drafts only. Nothing new is displayed until an administrator enables it.
INSERT INTO home_notice_pages (id, title, message, starts_on, ends_on, enabled, revision, link)
VALUES
  (2, '조앙원단에 오신 걸 환영합니다',
    '처음 오셨나요? 마음에 드는 원단 사진을 눌러 색상과 가격을 살펴보세요. 궁금한 점은 1대1 문의에 남겨주세요. 천천히 편안하게 둘러보세요.',
    '', '', 0, 1, 'support'),
  (3, '처음 주문하시는 분께',
    '1. 마음에 드는 원단과 수량을 고르고 담기를 눌러주세요.' || char(10) ||
    '2. 장바구니에서 상품과 배송비를 확인하고 주문서를 작성해 주세요.' || char(10) ||
    '3. 주문 접수 후 안내된 계좌로 입금해 주세요.',
    '', '', 0, 1, 'order'),
  (4, '배송 기간과 배송비 안내',
    '배송은 보통 3~5일 정도 걸립니다. 급히 받으셔야 한다면 주문서 요청사항에 필요하신 날짜를 적어주세요. 확인 후 가능한 일정을 안내해 드릴게요.' || char(10) ||
    '배송비는 기본 3,500원, 부피가 큰 원단 포함 시 4,000원, 제주·도서산간은 6,500원입니다. 주문서에서 적용 금액을 확인해 주세요.',
    '', '', 0, 1, 'support')
ON CONFLICT(id) DO NOTHING;
