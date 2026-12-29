//! 闲鱼（Goofish）MTOP HTTP 响应 JSON 字段解析与错误分类。

use serde_json::Value;
use xh_domain::account::RiskKind;
use xh_domain::ids::{BuyerId, ItemId, OrderId, SessionId};

use crate::error::ProtocolError;
use crate::types::{
    ItemSkuInfo, ItemSkuProperty, OrderDetail, PendingRateOrder, PendingShipmentSummary,
    RemoteItemDetail, RemoteItemListPage, RemoteItemSummary, RemoteOrderStatus,
};

/// mtop `ret` 错误码前缀 -> 错误分类（对齐闲鱼真实 MTOP 网关与风控错误码）。
const RET_CODE_TABLE: &[(&str, RetClass)] = &[
    ("SUCCESS", RetClass::Success),
    ("FAIL_SYS_TOKEN_EXOIRED", RetClass::TokenRefreshable),
    ("FAIL_SYS_TOKEN_EXPIRED", RetClass::TokenRefreshable),
    ("FAIL_SYS_TOKEN_EMPTY", RetClass::TokenRefreshable),
    ("FAIL_SYS_SESSION_EXPIRED", RetClass::SessionExpired),
    ("FAIL_SYS_USER_VALIDATE", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("FAIL_SYS_ILLEGAL_ACCESS", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("FAIL_BIZ_WUA_IS_MACHINE", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("RGV587_ERROR", RetClass::Risk(RiskKind::SliderCaptcha)),
    ("FAIL_SYS_TRAFFIC_LIMIT", RetClass::RateLimited),
    ("FAIL_SYS_FLOWLIMIT", RetClass::RateLimited),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetClass {
    Success,
    /// 网关 h5 token 过期：通常从响应 Set-Cookie 更新 `_m_h5_tk` 后重试一次即可。
    TokenRefreshable,
    /// 登录会话失效：需要重新扫码/更新 Cookie。
    SessionExpired,
    Risk(RiskKind),
    RateLimited,
    Other,
}

/// 根据 `ret` 首个元素分类。
pub fn classify_ret(ret: &str) -> RetClass {
    let lower = ret.to_ascii_lowercase();
    if ret.contains("被挤爆啦")
        || ret.contains("挤爆")
        || ret.contains("哎哟喂")
        || ret.contains("RGV587")
        || ret.contains("WUA_IS_MACHINE")
        || lower.contains("punish")
        || lower.contains("captcha")
        || lower.contains("validate")
    {
        return RetClass::Risk(RiskKind::SliderCaptcha);
    }
    if ret.contains("令牌过期") || ret.contains("令牌为空") {
        return RetClass::TokenRefreshable;
    }
    RET_CODE_TABLE
        .iter()
        .find(|(prefix, _)| ret.starts_with(prefix))
        .map(|(_, c)| *c)
        .unwrap_or(RetClass::Other)
}

/// 校验 mtop 响应信封，成功时返回 `data` 节点。
pub fn unwrap_mtop_envelope(body: &Value) -> Result<&Value, ProtocolError> {
    let ret = body
        .get("ret")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(Value::as_str)
        .ok_or_else(|| ProtocolError::Decode("missing `ret` field".into()))?;
    let (code, message) = ret.split_once("::").unwrap_or((ret, ""));
    match classify_ret(ret) {
        RetClass::Success => body
            .get("data")
            .ok_or_else(|| ProtocolError::Decode("missing `data` field".into())),
        RetClass::TokenRefreshable => Err(ProtocolError::Rejected {
            code: code.to_owned(),
            message: format!("h5 token refresh required: {message}"),
        }),
        RetClass::SessionExpired => Err(ProtocolError::TokenExpired(message.to_owned())),
        RetClass::Risk(kind) => {
            let punish_url = body
                .get("data")
                .and_then(|d| d.get("url"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let detail = match punish_url {
                Some(u) => format!("{code}: {message} (verify_url: {u})"),
                None => format!("{code}: {message}"),
            };
            Err(ProtocolError::RiskChallenge { kind, detail })
        }
        RetClass::RateLimited => Err(ProtocolError::RateLimited(message.to_owned())),
        RetClass::Other => Err(ProtocolError::Rejected {
            code: code.to_owned(),
            message: message.to_owned(),
        }),
    }
}

/// 解析 IM WebSocket `accessToken`（来自 `mtop.taobao.idlemessage.pc.login.token`）。
pub fn parse_ws_access_token(data: &Value) -> Result<String, ProtocolError> {
    let token = data
        .get("accessToken")
        .or_else(|| data.get("token"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProtocolError::Decode("missing `accessToken` in login.token response".into()))?;
    Ok(token.to_owned())
}

/// 解析闲鱼订单详情（兼容 `mtop.idle.web.trade.order.detail` 真实 `components[]` 及扁平结构）。
pub fn parse_order_detail(order_id: &OrderId, data: &Value) -> Result<OrderDetail, ProtocolError> {
    let components = data.get("components").and_then(Value::as_array);
    let ut_args = data.get("utArgs");
    let order_info_vo = find_component_data(components, "orderInfoVO");
    let order_status_vo = find_component_data(components, "orderStatusVO");
    let vo_item_info = order_info_vo.and_then(|vo| vo.get("itemInfo"));

    // 1. 提取买家 ID 与昵称
    let buyer_id = order_info_vo
        .and_then(|vo| first_str(vo, &[&["buyerUserId"], &["buyerId"]]))
        .or_else(|| {
            first_str(data, &[
                &["buyerInfo", "userId"],
                &["buyer", "userId"],
                &["orderInfo", "buyerId"],
                &["utArgs", "peerUserId"],
                &["peerUserId"],
            ])
        })
        .or_else(|| find_nested_str(components, &["buyerUserId", "buyerId", "peerUserId"]))
        .unwrap_or_else(|| "unknown".to_owned());

    let buyer_nick = first_str(data, &[
        &["buyerInfo", "nick"],
        &["buyerInfo", "userNick"],
        &["buyer", "nick"],
        &["orderInfo", "buyerNick"],
    ])
    .or_else(|| {
        order_info_vo
            .and_then(|vo| vo.get("orderInfoList"))
            .and_then(Value::as_array)
            .and_then(|arr| {
                arr.iter().find_map(|entry| {
                    let title = entry.get("title").and_then(Value::as_str).unwrap_or("");
                    if title.contains("买家昵称") || title == "买家" {
                        entry.get("value").and_then(val_str)
                    } else {
                        None
                    }
                })
            })
    })
    .or_else(|| find_nested_str(components, &["buyerNick", "peerUserNick", "userNick"]));

    // 2. 提取商品 ID、标题、SKU 与数量
    let item_id = vo_item_info
        .and_then(|ii| {
            first_str(ii, &[&["itemId"]]).or_else(|| {
                ii.get("jumpUrl")
                    .and_then(Value::as_str)
                    .and_then(|u| extract_url_query(u, "itemId").or_else(|| extract_url_query(u, "id")))
            })
        })
        .or_else(|| order_info_vo.and_then(|vo| first_str(vo, &[&["itemId"]])))
        .or_else(|| {
            first_str(data, &[
                &["itemInfo", "itemId"],
                &["item", "itemId"],
                &["orderInfo", "itemId"],
                &["utArgs", "itemId"],
                &["itemId"],
            ])
        })
        .or_else(|| find_nested_str(components, &["itemId"]))
        .ok_or_else(|| ProtocolError::Decode("order detail missing itemId".into()))?;

    let item_title = vo_item_info
        .and_then(|ii| first_str(ii, &[&["title"], &["itemTitle"]]))
        .or_else(|| {
            first_str(data, &[
                &["itemInfo", "title"],
                &["item", "title"],
                &["orderInfo", "itemTitle"],
            ])
        })
        .or_else(|| find_nested_str(components, &["itemTitle", "title"]));

    let sku_id = vo_item_info
        .and_then(|ii| first_str(ii, &[&["skuId"]]))
        .or_else(|| {
            first_str(data, &[
                &["itemInfo", "skuId"],
                &["orderInfo", "skuId"],
            ])
        })
        .or_else(|| find_nested_str(components, &["skuId"]));

    let sku_name = vo_item_info
        .and_then(|ii| first_str(ii, &[&["skuInfo"], &["skuText"], &["skuName"]]))
        .or_else(|| {
            first_str(data, &[
                &["itemInfo", "skuInfo"],
                &["itemInfo", "skuText"],
                &["itemInfo", "skuName"],
                &["orderInfo", "skuName"],
            ])
        })
        .or_else(|| find_nested_str(components, &["skuInfo", "skuText", "skuName", "specText"]));

    let quantity = vo_item_info
        .and_then(|ii| first_i64(ii, &[&["buyAmount"], &["quantity"]]))
        .or_else(|| {
            first_i64(data, &[
                &["itemInfo", "buyAmount"],
                &["itemInfo", "quantity"],
                &["orderInfo", "quantity"],
                &["orderInfo", "buyAmount"],
            ])
        })
        .unwrap_or(1)
        .max(1) as u32;

    // 3. 解析订单状态（优先 orderStatusVO.orderStatusInfo.title 与 status 节点）
    let raw_status = order_status_vo
        .and_then(|sv| {
            first_str(sv, &[
                &["orderStatusInfo", "title"],
                &["orderStatusInfo", "mainTitle"],
                &["statusText"],
            ])
            .or_else(|| extract_status_from_nodes(sv.get("orderStatusNodeList")))
        })
        .or_else(|| {
            first_str(data, &[
                &["orderInfo", "statusText"],
                &["orderInfo", "status"],
                &["statusText"],
                &["status"],
                &["utArgs", "orderStatusName"],
            ])
        })
        .or_else(|| find_nested_str(components, &["orderStatusName", "statusText", "mainTitle"]))
        .unwrap_or_default();
    let mut status = map_remote_order_status(&raw_status);
    if status == RemoteOrderStatus::Unknown {
        if let Some(code) = first_i64(data, &[&["status"], &["utArgs", "orderStatus"]]) {
            status = match code {
                1 => RemoteOrderStatus::WaitingPayment,
                2 => RemoteOrderStatus::Paid,
                3 => RemoteOrderStatus::Shipped,
                4 => RemoteOrderStatus::Completed,
                5 => RemoteOrderStatus::Closed,
                _ => RemoteOrderStatus::Unknown,
            };
        }
    }

    // 4. 金额（分）、会话 ID、付款时间
    let amount_cents = first_i64(data, &[
        &["orderInfo", "actualPaidFee"],
        &["orderInfo", "priceCents"],
        &["priceInfo", "actualPaidFee"],
    ])
    .or_else(|| {
        order_info_vo
            .and_then(|vo| first_str(vo, &[&["priceInfo", "amount", "value"]]))
            .and_then(|p| parse_yuan_to_cents(&p))
    })
    .or_else(|| {
        vo_item_info
            .and_then(|ii| first_str(ii, &[&["price"], &["actualPaidPrice"]]))
            .and_then(|p| parse_yuan_to_cents(&p))
    });
    let session_id = first_str(data, &[
        &["imInfo", "sessionId"],
        &["orderInfo", "sessionId"],
        &["sessionId"],
    ])
    .or_else(|| ut_args.and_then(|u| u.get("sessionId")).and_then(val_str))
    .map(SessionId::new);

    let paid_at_ms = first_i64(data, &[
        &["orderInfo", "payTime"],
        &["orderInfo", "paidAt"],
        &["payTime"],
    ]);

    Ok(OrderDetail {
        order_id: order_id.clone(),
        buyer_id: BuyerId::new(buyer_id),
        buyer_nick,
        item_id: ItemId::new(item_id),
        item_title,
        sku_id,
        sku_name,
        quantity,
        status,
        amount_cents,
        session_id,
        paid_at_ms,
    })
}

/// 解析待发货订单列表（兼容真实 `mtop.taobao.idle.trade.merchant.sold.get` 的 `module.items` 结构与旧扁平结构）。
pub fn parse_pending_orders(data: &Value) -> Result<Vec<OrderId>, ProtocolError> {
    Ok(parse_pending_shipment_summaries(data)?
        .into_iter()
        .map(|s| s.order_id)
        .collect())
}

/// 解析待发货订单完整摘要列表（含 `item_id`、`buyer_id`、`buyer_nick`、`sku_name`、`quantity`）。
pub fn parse_pending_shipment_summaries(
    data: &Value,
) -> Result<Vec<PendingShipmentSummary>, ProtocolError> {
    let mut out = Vec::new();
    let candidates = data
        .get("module")
        .and_then(|m| {
            m.get("items")
                .or_else(|| m.get("list"))
                .or_else(|| m.get("orderList"))
        })
        .or_else(|| {
            data.get("data")
                .and_then(|d| d.get("module"))
                .and_then(|m| m.get("items").or_else(|| m.get("list")))
        })
        .or_else(|| data.get("list"))
        .or_else(|| data.get("orders"))
        .or_else(|| data.get("orderList"))
        .or_else(|| data.get("items"))
        .and_then(Value::as_array);

    if let Some(arr) = candidates {
        for item in arr {
            let common = item.get("commonData");
            // 退款中的订单严禁自动发货
            if let Some(in_refund) = common.and_then(|c| c.get("inRefund")) {
                let is_refunding = match in_refund {
                    Value::Bool(b) => *b,
                    Value::String(s) => s.eq_ignore_ascii_case("true") || s == "1",
                    Value::Number(n) => n.as_i64() == Some(1),
                    _ => false,
                };
                if is_refunding {
                    continue;
                }
            }

            let status_txt = common
                .and_then(|c| first_str(c, &[&["orderStatus"], &["statusText"], &["status"]]))
                .or_else(|| first_str(item, &[&["statusText"], &["status"], &["orderStatusName"]]))
                .unwrap_or_default();
            // 若列表带状态字段则仅收集已付款待发货单；无状态字段时（请求已按 NOT_SHIP 筛选）直接收集
            if !status_txt.is_empty() && !map_remote_order_status(&status_txt).is_shippable() {
                continue;
            }
            let oid = common
                .and_then(|c| first_str(c, &[&["orderId"], &["bizOrderId"], &["tid"]]))
                .or_else(|| first_str(item, &[&["orderId"], &["bizOrderId"], &["tid"], &["id"]]));
            let Some(oid) = oid.filter(|s| !s.is_empty()) else {
                continue;
            };

            let item_id = common
                .and_then(|c| first_str(c, &[&["itemId"]]))
                .or_else(|| first_str(item, &[&["itemVO", "itemId"], &["itemId"]]))
                .map(ItemId::new);
            let buyer_id = first_str(
                item,
                &[
                    &["buyerInfoVO", "buyerId"],
                    &["buyerInfoVO", "userId"],
                    &["commonData", "buyerId"],
                    &["buyerId"],
                ],
            )
            .map(BuyerId::new);
            let buyer_nick = first_str(
                item,
                &[
                    &["buyerInfoVO", "userNick"],
                    &["buyerInfoVO", "nick"],
                    &["buyerNick"],
                ],
            );
            let sku_name = item
                .get("itemVO")
                .and_then(|iv| iv.get("itemInfoLines"))
                .and_then(Value::as_array)
                .and_then(|lines| {
                    lines.iter().find_map(|ln| {
                        let k = ln.get("key").and_then(Value::as_str).unwrap_or("");
                        let v = ln.get("value").and_then(val_str)?;
                        if k.contains("规格") || k.contains("款式") || k.contains("SKU") {
                            Some(v)
                        } else {
                            None
                        }
                    })
                });
            let quantity = first_i64(item, &[&["priceVO", "buyNum"], &["quantity"]])
                .filter(|&q| q > 0)
                .map(|q| q as u32);

            out.push(PendingShipmentSummary {
                order_id: OrderId::new(oid),
                item_id,
                buyer_id,
                buyer_nick,
                sku_name,
                quantity,
            });
        }
    }
    Ok(out)
}

/// 解析待卖家评价订单列表（`mtop.taobao.idle.merchant.rate.list`）。
pub fn parse_pending_rates(data: &Value) -> Result<Vec<PendingRateOrder>, ProtocolError> {
    let mut out = Vec::new();
    let candidates = data
        .get("module")
        .and_then(|m| {
            m.get("items")
                .or_else(|| m.get("list"))
                .or_else(|| m.get("rateList"))
        })
        .or_else(|| {
            data.get("data")
                .and_then(|d| d.get("module"))
                .and_then(|m| m.get("items").or_else(|| m.get("list")))
        })
        .or_else(|| data.get("list"))
        .or_else(|| data.get("items"))
        .and_then(Value::as_array);

    let Some(arr) = candidates else {
        return Ok(out);
    };

    for item in arr {
        let common = item.get("commonData");
        let oid = common
            .and_then(|c| first_str(c, &[&["orderId"], &["tradeId"], &["bizOrderId"], &["tid"]]))
            .or_else(|| first_str(item, &[&["orderId"], &["tradeId"], &["bizOrderId"], &["tid"]]));
        let Some(oid) = oid.filter(|s| !s.is_empty()) else {
            continue;
        };

        // 跳过卖家已评价的记录
        let seller_rated = common
            .and_then(|c| first_i64(c, &[&["sellerRateStatus"]]))
            .is_some_and(|st| st == 1 || st == 2)
            || first_str(item, &[&["rateStatusText"], &["sellerRateDesc"]])
                .is_some_and(|s| s.contains("双方已评") || s.contains("你已评价") || s.contains("卖家已评"));
        if seller_rated {
            continue;
        }

        // 判断买家是否已完成评论（仅基于结构化字段与精确状态文案，严禁对整条 JSON 做模糊子串匹配）
        let structured_buyer_rate = item
            .get("buyerRate")
            .or_else(|| item.get("buyerRateVO"))
            .or_else(|| item.get("buyerFeedback"))
            .or_else(|| item.get("peerRate"))
            .is_some_and(is_nonempty_buyer_rate_value);
        let status_texts: Vec<String> = [
            first_str(item, &[&["rateStatusText"]]),
            first_str(item, &[&["buyerRateDesc"]]),
            first_str(item, &[&["statusText"]]),
            first_str(item, &[&["subStatusText"]]),
            common.and_then(|c| first_str(c, &[&["rateStatusText"], &["buyerRateDesc"]])),
        ]
        .into_iter()
        .flatten()
        .collect();
        let has_negative_rate_text = status_texts.iter().any(|s| {
            s.contains("等待买家")
                || s.contains("待买家")
                || s.contains("未评价")
                || s.contains("买家未评")
        });
        let has_positive_rate_text = !has_negative_rate_text
            && status_texts.iter().any(|s| {
                s.contains("买家已评")
                    || s.contains("对方已评")
                    || s.contains("待你回评")
                    || s.contains("等待你评价")
                    || s.contains("去回评")
                    || s.contains("给了你")
            });
        let buyer_rated_flag = !has_negative_rate_text
            && (structured_buyer_rate
                || common
                    .and_then(|c| first_i64(c, &[&["buyerRateStatus"]]))
                    .is_some_and(|st| st == 1 || st == 2 || st == 4)
                || common
                    .and_then(|c| c.get("buyerRated"))
                    .and_then(Value::as_bool)
                    == Some(true)
                || item.get("buyerRated").and_then(Value::as_bool) == Some(true)
                || has_positive_rate_text);

        let buyer_id = first_str(
            item,
            &[
                &["buyerInfoVO", "buyerId"],
                &["buyerInfoVO", "userId"],
                &["commonData", "buyerId"],
                &["buyerId"],
            ],
        )
        .map(BuyerId::new);
        let item_id = common
            .and_then(|c| first_str(c, &[&["itemId"]]))
            .or_else(|| first_str(item, &[&["itemVO", "itemId"], &["itemId"]]))
            .map(ItemId::new);
        let buyer_rated_at_ms = first_i64(
            item,
            &[
                &["buyerRateTime"],
                &["buyerRateVO", "rateTime"],
                &["commonData", "buyerRateTime"],
            ],
        );

        out.push(PendingRateOrder {
            order_id: OrderId::new(oid),
            buyer_id,
            item_id,
            buyer_rated: buyer_rated_flag,
            buyer_rated_at_ms,
        });
    }
    Ok(out)
}

fn is_nonempty_buyer_rate_value(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::String(s) => {
            let t = s.trim();
            !t.is_empty() && !t.contains("未评价") && !t.contains("等待买家")
        }
        Value::Object(map) => {
            if map.is_empty() {
                return false;
            }
            if map.get("rated").and_then(Value::as_bool) == Some(true) {
                return true;
            }
            if map
                .get("rateStatus")
                .and_then(|x| x.as_i64().or_else(|| x.as_str().and_then(|s| s.parse().ok())))
                .is_some_and(|st| st == 1 || st == 2 || st == 4)
            {
                return true;
            }
            ["feedback", "content", "comment", "rateContent", "rateTime", "createTime"]
                .iter()
                .any(|k| match map.get(*k) {
                    Some(Value::String(s)) => !s.trim().is_empty(),
                    Some(Value::Number(n)) => n.as_i64().unwrap_or(0) > 0,
                    _ => false,
                })
        }
        _ => false,
    }
}

/// 解析图片上传结果，返回图片 URL。
pub fn parse_image_upload(body: &Value) -> Result<String, ProtocolError> {
    first_str(body, &[
        &["object", "url"],
        &["data", "url"],
        &["url"],
        &["data", "imageUrl"],
    ])
    .ok_or_else(|| ProtocolError::Decode("image upload response missing url".into()))
}

/// 解析个人版在售商品列表（`mtop.idle.web.xyh.item.list`）。
pub fn parse_personal_item_list(
    data: &Value,
    page: u32,
    page_size: u32,
) -> Result<RemoteItemListPage, ProtocolError> {
    let mut items = Vec::new();
    if let Some(cards) = data.get("cardList").and_then(Value::as_array) {
        for card in cards {
            let cd = card.get("cardData").unwrap_or(card);
            let Some(id_str) = first_str(cd, &[&["id"], &["itemId"]]) else {
                continue;
            };
            let title = first_str(cd, &[&["title"], &["itemTitle"]]).unwrap_or_else(|| id_str.clone());
            let price_raw = first_str(cd, &[&["priceInfo", "price"], &["price"]]);
            let pre_text = first_str(cd, &[&["priceInfo", "preText"]]).unwrap_or_default();
            let price_cents = price_raw.as_deref().and_then(parse_yuan_to_cents);
            let price_text = price_raw.map(|p| {
                if pre_text.is_empty() {
                    format!("¥{p}")
                } else {
                    format!("{pre_text}{p}")
                }
            });
            let image_url = first_str(cd, &[&["picInfo", "picUrl"], &["picInfo", "url"], &["picUrl"]])
                .map(|u| normalize_https_url(&u));
            let status_code = first_i64(cd, &[&["itemStatus"]]);
            let status = map_item_status(status_code, first_str(cd, &[&["itemStatusDesc"]]).as_deref());
            let category_id = first_str(cd, &[&["categoryId"]]);
            let detail_url = first_str(cd, &[&["detailUrl"]])
                .map(|u| normalize_https_url(&u))
                .or_else(|| Some(format!("https://www.goofish.com/item?id={id_str}")));

            items.push(RemoteItemSummary {
                item_id: ItemId::new(id_str),
                title,
                price_cents,
                price_text,
                image_url,
                status,
                quantity: first_i64(cd, &[&["quantity"]]),
                category_id,
                detail_url,
                source: "personal".to_owned(),
                skus: Vec::new(),
            });
        }
    }

    let has_more = data
        .get("nextPage")
        .and_then(Value::as_bool)
        .unwrap_or_else(|| items.len() >= page_size as usize);

    Ok(RemoteItemListPage {
        items,
        page,
        page_size,
        has_more,
        source: "personal".to_owned(),
    })
}

/// 解析鱼小铺卖家平台在售商品列表（`mtop.alibaba.idle.seller.pc.common.item.search`）。
pub fn parse_seller_item_list(
    data: &Value,
    page: u32,
    page_size: u32,
) -> Result<RemoteItemListPage, ProtocolError> {
    let biz = data.get("data").filter(|v| v.is_object()).unwrap_or(data);
    let mut items = Vec::new();
    if let Some(arr) = biz.get("itemSearchResponseList").and_then(Value::as_array) {
        for raw in arr {
            let Some(id_str) = first_str(raw, &[&["itemId"], &["id"]]) else {
                continue;
            };
            let title = first_str(raw, &[&["title"]]).unwrap_or_else(|| id_str.clone());
            let skus = parse_sku_list(raw.get("idleItemSkuList"), true);
            let price_raw = first_str(raw, &[&["reservePrice"], &["price"]]);
            let price_cents = price_raw
                .as_deref()
                .and_then(parse_yuan_to_cents)
                .or_else(|| skus.iter().filter_map(|s| s.price_cents).filter(|&p| p > 0).min());
            let price_text = price_raw.map(|p| {
                if p.starts_with('¥') {
                    p
                } else {
                    format!("¥{p}")
                }
            }).or_else(|| format_sku_price_range(&skus, price_cents));
            let image_url = first_str(raw, &[&["itemImageUrl"], &["imageUrl"]])
                .map(|u| normalize_https_url(&u));
            let status = map_item_status(
                first_i64(raw, &[&["itemStatus"]]),
                first_str(raw, &[&["itemStatusDesc"]]).as_deref(),
            );
            let detail_url = Some(format!("https://www.goofish.com/item?id={id_str}"));

            items.push(RemoteItemSummary {
                item_id: ItemId::new(id_str),
                title,
                price_cents,
                price_text,
                image_url,
                status,
                quantity: first_i64(raw, &[&["quantity"]]),
                category_id: first_str(raw, &[&["categoryId"]]),
                detail_url,
                source: "seller".to_owned(),
                skus,
            });
        }
    }

    let has_more = biz
        .get("hasNextPage")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    Ok(RemoteItemListPage {
        items,
        page,
        page_size,
        has_more,
        source: "seller".to_owned(),
    })
}

/// 解析鱼小铺卖家后台编辑详情（`mtop.idle.pc.backend.idleitem.editdetail`）。
pub fn parse_seller_item_edit_detail(
    requested_item_id: &ItemId,
    data: &Value,
) -> Result<RemoteItemDetail, ProtocolError> {
    let item_id_str = first_str(data, &[&["itemId"], &["id"]])
        .ok_or_else(|| ProtocolError::Decode("seller editdetail missing itemId".into()))?;
    let item_id_str = if item_id_str.is_empty() {
        requested_item_id.as_str().to_owned()
    } else {
        item_id_str
    };

    let text_dto = data.get("itemTextDTO");
    let price_dto = data.get("itemPriceDTO");
    let cat_dto = data.get("itemCatDTO");

    let description = text_dto.and_then(|t| first_str(t, &[&["desc"], &["description"]]));
    let title = text_dto
        .and_then(|t| first_str(t, &[&["title"]]))
        .or_else(|| first_str(data, &[&["title"]]))
        .unwrap_or_else(|| item_id_str.clone());

    let skus = parse_sku_list(
        data.get("itemSkuList")
            .or_else(|| data.get("idleItemSkuList"))
            .or_else(|| data.get("skuList")),
        true,
    );

    let price_cents = price_dto
        .and_then(|p| first_i64(p, &[&["priceInCent"]]))
        .filter(|&v| v > 0)
        .or_else(|| skus.iter().filter_map(|s| s.price_cents).filter(|&v| v > 0).min());
    let original_price_cents = price_dto
        .and_then(|p| first_i64(p, &[&["origPriceInCent"]]))
        .filter(|&orig| orig > 0 && price_cents.map_or(true, |p| orig > p));
    let price_text = format_sku_price_range(&skus, price_cents);

    let quantity = if !skus.is_empty() {
        Some(skus.iter().filter_map(|s| s.quantity).sum())
    } else {
        first_i64(data, &[&["quantity"]])
    };

    let mut image_urls = Vec::new();
    if let Some(arr) = data.get("imageInfoDOList").and_then(Value::as_array) {
        for img in arr {
            // type == 0 或未标 type 为图片（非 0 为视频）
            if first_i64(img, &[&["type"]]).unwrap_or(0) != 0 {
                continue;
            }
            if let Some(u) = first_str(img, &[&["url"], &["picUrl"]]) {
                let norm = normalize_https_url(&u);
                if !norm.is_empty() && !image_urls.contains(&norm) {
                    image_urls.push(norm);
                }
            }
        }
    }

    let category_id = cat_dto.and_then(|c| first_str(c, &[&["catId"], &["channelCatId"]]));
    let status = map_item_status(
        first_i64(data, &[&["itemStatus"]]),
        first_str(data, &[&["itemStatusDesc"], &["itemStatusStr"]]).as_deref(),
    );

    Ok(RemoteItemDetail {
        detail_url: format!("https://www.goofish.com/item?id={item_id_str}"),
        item_id: ItemId::new(item_id_str),
        title,
        description,
        price_cents,
        original_price_cents,
        price_text,
        quantity,
        status,
        category_id,
        image_urls,
        browse_count: first_i64(data, &[&["browseCnt"]]),
        want_count: first_i64(data, &[&["wantCnt"]]),
        seller_id: first_str(data, &[&["sellerId"], &["userId"]]),
        seller_nick: None,
        skus,
    })
}

/// 解析单个商品完整详情（`mtop.taobao.idle.pc.detail`，含全部 SKU ID、规格、价格、库存与主图）。
pub fn parse_remote_item_detail(
    requested_item_id: &ItemId,
    data: &Value,
) -> Result<RemoteItemDetail, ProtocolError> {
    let item = data.get("itemDO").filter(|v| v.is_object()).unwrap_or(data);
    let seller = data.get("sellerDO").filter(|v| v.is_object());

    let item_id_str = first_str(item, &[&["itemId"], &["id"]])
        .unwrap_or_else(|| requested_item_id.as_str().to_owned());

    let description = first_str(item, &[&["desc"], &["description"]]);
    let title = first_str(item, &[&["title"], &["itemTitle"]])
        .or_else(|| {
            description.as_deref().map(|d| {
                d.lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or(d)
                    .chars()
                    .take(60)
                    .collect::<String>()
            })
        })
        .unwrap_or_else(|| item_id_str.clone());

    // pc.detail 中的 skuList[].price 单位为分（cent）
    let skus = parse_sku_list(
        item.get("skuList")
            .or_else(|| item.get("idleItemSkuList"))
            .or_else(|| data.get("skuList")),
        false,
    );

    let sold_price_cents = first_str(item, &[&["soldPrice"], &["price"]])
        .as_deref()
        .and_then(parse_yuan_to_cents)
        .or_else(|| skus.iter().filter_map(|s| s.price_cents).min());
    let original_price_cents = first_str(item, &[&["originalPrice"]])
        .as_deref()
        .and_then(parse_yuan_to_cents);

    let price_text = {
        let valid: Vec<i64> = skus.iter().filter_map(|s| s.price_cents).filter(|&p| p > 0).collect();
        if !valid.is_empty() {
            let lo = *valid.iter().min().unwrap();
            let hi = *valid.iter().max().unwrap();
            if lo == hi {
                Some(format_cents_yuan(lo))
            } else {
                Some(format!("{} ~ {}", format_cents_yuan(lo), format_cents_yuan(hi)))
            }
        } else {
            sold_price_cents.map(format_cents_yuan)
        }
    };

    let quantity = first_i64(item, &[&["quantity"], &["stock"]]).or_else(|| {
        if skus.is_empty() {
            None
        } else {
            Some(skus.iter().filter_map(|s| s.quantity).sum())
        }
    });

    let status = map_item_status(
        first_i64(item, &[&["itemStatus"]]),
        first_str(item, &[&["itemStatusStr"], &["itemStatusDesc"]]).as_deref(),
    );

    let mut image_urls = Vec::new();
    if let Some(arr) = item.get("imageInfos").and_then(Value::as_array) {
        for img in arr {
            if let Some(u) = first_str(img, &[&["url"], &["picUrl"]]) {
                let norm = normalize_https_url(&u);
                if !norm.is_empty() && !image_urls.contains(&norm) {
                    image_urls.push(norm);
                }
            }
        }
    }
    if image_urls.is_empty() {
        if let Some(u) = first_str(item, &[&["picUrl"], &["itemImageUrl"]]) {
            let norm = normalize_https_url(&u);
            if !norm.is_empty() {
                image_urls.push(norm);
            }
        }
    }

    let browse_count = first_i64(item, &[&["browseCnt"], &["viewCount"]]);
    let want_count = first_i64(item, &[&["wantCnt"], &["collectCnt"], &["favorCnt"]]);
    let category_id = first_str(item, &[&["categoryId"], &["channelCatId"]]);
    let seller_id = seller.and_then(|s| first_str(s, &[&["sellerId"], &["userId"]]));
    let seller_nick = seller.and_then(|s| first_str(s, &[&["nick"], &["userNick"], &["uniqueName"]]));

    Ok(RemoteItemDetail {
        detail_url: format!("https://www.goofish.com/item?id={item_id_str}"),
        item_id: ItemId::new(item_id_str),
        title,
        description,
        price_cents: sold_price_cents,
        original_price_cents,
        price_text,
        quantity,
        status,
        category_id,
        image_urls,
        browse_count,
        want_count,
        seller_id,
        seller_nick,
        skus,
    })
}

fn parse_sku_list(raw_list: Option<&Value>, seller_mode: bool) -> Vec<ItemSkuInfo> {
    let Some(arr) = raw_list.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for sku in arr {
        let Some(sku_id) = first_str(sku, &[&["skuId"], &["sku_id"], &["id"]]) else {
            continue;
        };
        let inventory_id = first_str(sku, &[&["inventoryId"], &["inventory_id"]]);
        let quantity = first_i64(sku, &[&["quantity"], &["stock"]]);

        // 价格解析：
        // - 鱼小铺列表优先 features.priceYuan（元）或 priceInCent（分）
        // - pc.detail 中 sku.price 为整型分（例如 1990 = ¥19.90），若带小数点则按元转分
        let price_cents = if seller_mode {
            first_str(sku, &[&["features", "priceYuan"]])
                .as_deref()
                .and_then(parse_yuan_to_cents)
                .or_else(|| first_i64(sku, &[&["priceInCent"], &["price"]]))
        } else {
            first_i64(sku, &[&["priceInCent"]])
                .or_else(|| match sku.get("price") {
                    Some(Value::Number(n)) => {
                        if let Some(i) = n.as_i64() {
                            Some(i)
                        } else {
                            n.as_f64().map(|f| (f * 100.0).round() as i64)
                        }
                    }
                    Some(Value::String(s)) => {
                        let t = s.trim();
                        if t.contains('.') {
                            parse_yuan_to_cents(t)
                        } else {
                            t.parse::<i64>().ok()
                        }
                    }
                    _ => None,
                })
                .or_else(|| {
                    first_str(sku, &[&["features", "priceYuan"]])
                        .as_deref()
                        .and_then(parse_yuan_to_cents)
                })
        };

        let mut properties = Vec::new();
        if let Some(props) = sku.get("propertyList").and_then(Value::as_array) {
            for p in props {
                let name = first_str(p, &[&["propertyText"], &["propertyName"], &["name"]])
                    .unwrap_or_default();
                let value = first_str(p, &[&["valueText"], &["valueName"], &["value"]])
                    .unwrap_or_default();
                if name.is_empty() && value.is_empty() {
                    continue;
                }
                properties.push(ItemSkuProperty {
                    name,
                    value,
                    property_id: first_str(p, &[&["propertyId"]]),
                    value_id: first_str(p, &[&["valueId"]]),
                });
            }
        }

        let spec_text = if properties.is_empty() {
            first_str(sku, &[&["skuText"], &["specText"], &["title"]])
                .unwrap_or_else(|| "默认规格".to_owned())
        } else {
            properties
                .iter()
                .map(|p| {
                    if p.name.is_empty() {
                        p.value.clone()
                    } else if p.value.is_empty() {
                        p.name.clone()
                    } else {
                        format!("{}:{}", p.name, p.value)
                    }
                })
                .collect::<Vec<_>>()
                .join(";")
        };

        out.push(ItemSkuInfo {
            sku_id,
            inventory_id,
            spec_text,
            price_cents,
            quantity,
            properties,
        });
    }
    out
}

fn map_item_status(code: Option<i64>, desc: Option<&str>) -> String {
    if let Some(d) = desc.map(str::trim).filter(|s| !s.is_empty()) {
        if d.contains("在售") || d.contains("在卖") || d.contains("出售中") {
            return "on_sale".to_owned();
        }
        if d.contains("已售") || d.contains("卖出") {
            return "sold".to_owned();
        }
        if d.contains("下架") {
            return "off_shelf".to_owned();
        }
        return d.to_owned();
    }
    match code {
        Some(0) | None => "on_sale".to_owned(),
        Some(1) => "sold".to_owned(),
        Some(2) => "off_shelf".to_owned(),
        Some(other) => format!("status_{other}"),
    }
}

fn format_sku_price_range(skus: &[ItemSkuInfo], fallback_cents: Option<i64>) -> Option<String> {
    let valid: Vec<i64> = skus
        .iter()
        .filter_map(|s| s.price_cents)
        .filter(|&p| p > 0)
        .collect();
    if !valid.is_empty() {
        let lo = *valid.iter().min().unwrap();
        let hi = *valid.iter().max().unwrap();
        if lo == hi {
            Some(format_cents_yuan(lo))
        } else {
            Some(format!("{} ~ {}", format_cents_yuan(lo), format_cents_yuan(hi)))
        }
    } else {
        fallback_cents.map(format_cents_yuan)
    }
}

fn normalize_https_url(raw: &str) -> String {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("//") {
        format!("https://{rest}")
    } else if let Some(rest) = s.strip_prefix("http://") {
        format!("https://{rest}")
    } else {
        s.to_owned()
    }
}

fn format_cents_yuan(cents: i64) -> String {
    format!("¥{:.2}", (cents as f64) / 100.0)
}

fn map_remote_order_status(raw: &str) -> RemoteOrderStatus {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    if s.contains("退款") || lower == "refunding" {
        RemoteOrderStatus::Refunding
    } else if s.contains("关闭") || s.contains("取消") || lower == "closed" || lower == "trade_closed" {
        RemoteOrderStatus::Closed
    } else if s.contains("交易成功") || s.contains("已完成") || lower == "completed" || lower == "trade_finished" || lower == "success" {
        RemoteOrderStatus::Completed
    } else if s.contains("已发货") || s.contains("待收货") || lower == "shipped" || lower == "wait_buyer_confirm_goods" || lower == "shipped_wait_confirm" {
        RemoteOrderStatus::Shipped
    } else if s.contains("待发货")
        || s.contains("已付款")
        || s.contains("等待卖家发货")
        || s.contains("等待你发货")
        || lower == "paid"
        || lower == "not_ship"
        || lower == "wait_send"
        || lower == "wait_seller_send_goods"
    {
        RemoteOrderStatus::Paid
    } else if s.contains("待付款") || s.contains("等待买家付款") || lower == "waiting_payment" || lower == "wait_buyer_pay" || lower == "unpaid" {
        RemoteOrderStatus::WaitingPayment
    } else {
        RemoteOrderStatus::Unknown
    }
}

fn find_component_data<'a>(components: Option<&'a Vec<Value>>, render_type: &str) -> Option<&'a Value> {
    let arr = components?;
    for comp in arr {
        if comp.get("render").and_then(Value::as_str) == Some(render_type) {
            return comp.get("data");
        }
    }
    None
}

fn extract_status_from_nodes(nodes: Option<&Value>) -> Option<String> {
    let arr = nodes.and_then(Value::as_array)?;
    // 优先匹配标记为当前节点的项，否则取最后一个非空标题节点
    let mut last_title: Option<String> = None;
    for node in arr {
        let title = node.get("title").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty());
        if let Some(t) = title {
            let is_current = node.get("current").and_then(Value::as_bool) == Some(true)
                || node.get("active").and_then(Value::as_bool) == Some(true)
                || node.get("status").and_then(Value::as_str) == Some("current");
            if is_current {
                return Some(t.to_owned());
            }
            last_title = Some(t.to_owned());
        }
    }
    last_title
}

fn parse_yuan_to_cents(raw: &str) -> Option<i64> {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let val: f64 = cleaned.parse().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some((val * 100.0).round() as i64)
    } else {
        None
    }
}

fn val_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn first_str(root: &Value, paths: &[&[&str]]) -> Option<String> {
    for path in paths {
        let mut cur = root;
        let mut ok = true;
        for seg in *path {
            if let Some(next) = cur.get(*seg) {
                cur = next;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            if let Some(s) = val_str(cur) {
                return Some(s);
            }
        }
    }
    None
}

fn first_i64(root: &Value, paths: &[&[&str]]) -> Option<i64> {
    for path in paths {
        let mut cur = root;
        let mut ok = true;
        for seg in *path {
            if let Some(next) = cur.get(*seg) {
                cur = next;
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            match cur {
                Value::Number(n) => {
                    if let Some(i) = n.as_i64() {
                        return Some(i);
                    }
                }
                Value::String(s) => {
                    if let Ok(i) = s.trim().parse::<i64>() {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_url_query(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.trim().is_empty() {
                return Some(v.trim().to_owned());
            }
        }
    }
    None
}

fn find_nested_str(components: Option<&Vec<Value>>, keys: &[&str]) -> Option<String> {
    let arr = components?;
    for comp in arr {
        let data = comp.get("data").unwrap_or(comp);
        for key in keys {
            if let Some(s) = data.get(*key).and_then(val_str) {
                return Some(s);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn envelope_success() {
        let body = json!({"ret": ["SUCCESS::调用成功"], "data": {"x": 1}});
        assert_eq!(unwrap_mtop_envelope(&body).unwrap()["x"], 1);
    }

    #[test]
    fn envelope_errors_are_classified() {
        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_SYS_SESSION_EXPIRED::Session过期"]})).unwrap_err();
        assert!(matches!(e, ProtocolError::TokenExpired(_)));
        assert!(e.is_session_fatal());

        let e = unwrap_mtop_envelope(&json!({"ret": ["RGV587_ERROR::SM::哎哟喂"], "data": {"url": "https://h5api.m.goofish.com/punish?x=1"}})).unwrap_err();
        assert!(matches!(e, ProtocolError::RiskChallenge { kind: RiskKind::SliderCaptcha, ref detail } if detail.contains("verify_url")));

        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_SYS_ILLEGAL_ACCESS::非法请求"]})).unwrap_err();
        assert!(matches!(e, ProtocolError::RiskChallenge { kind: RiskKind::SliderCaptcha, .. }));

        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_SYS_TOKEN_EXOIRED::令牌过期"]})).unwrap_err();
        assert!(!e.is_session_fatal());

        let e = unwrap_mtop_envelope(&json!({"ret": ["FAIL_BIZ_X::业务错误"]})).unwrap_err();
        assert_eq!(
            e,
            ProtocolError::Rejected {
                code: "FAIL_BIZ_X".into(),
                message: "业务错误".into()
            }
        );

        assert!(matches!(
            unwrap_mtop_envelope(&json!({"data": {}})),
            Err(ProtocolError::Decode(_))
        ));
    }

    #[test]
    fn parse_token_and_order_detail() {
        let tok = parse_ws_access_token(&json!({"accessToken": "tok_xyz"})).unwrap();
        assert_eq!(tok, "tok_xyz");

        let detail = parse_order_detail(
            &OrderId::new("ORD123"),
            &json!({
                "buyerInfo": { "userId": "u88", "nick": "小闲" },
                "itemInfo": { "itemId": "it99", "title": "VIP月卡", "skuText": "30天", "quantity": 2 },
                "orderInfo": { "statusText": "等待卖家发货", "actualPaidFee": 1990 }
            }),
        )
        .unwrap();
        assert_eq!(detail.buyer_id.as_str(), "u88");
        assert_eq!(detail.item_id.as_str(), "it99");
        assert_eq!(detail.sku_name.as_deref(), Some("30天"));
        assert_eq!(detail.quantity, 2);
        assert_eq!(detail.status, RemoteOrderStatus::Paid);

        // 真实 components[orderInfoVO, orderStatusVO] 格式
        let detail2 = parse_order_detail(
            &OrderId::new("ORD456"),
            &json!({
                "peerUserId": "buyer_top",
                "components": [
                    {
                        "render": "orderInfoVO",
                        "data": {
                            "buyerUserId": "buyer_vo",
                            "itemInfo": {
                                "itemId": "item_777",
                                "title": "云盘月卡",
                                "skuInfo": "规格:30天卡",
                                "buyAmount": "3",
                                "price": "¥19.90"
                            }
                        }
                    },
                    {
                        "render": "orderStatusVO",
                        "data": {
                            "orderStatusInfo": { "title": "买家已付款，等待你发货" }
                        }
                    }
                ]
            }),
        )
        .unwrap();
        assert_eq!(detail2.buyer_id.as_str(), "buyer_vo");
        assert_eq!(detail2.item_id.as_str(), "item_777");
        assert_eq!(detail2.sku_name.as_deref(), Some("规格:30天卡"));
        assert_eq!(detail2.quantity, 3);
        assert_eq!(detail2.amount_cents, Some(1990));
        assert_eq!(detail2.status, RemoteOrderStatus::Paid);

        // 真实 merchant.sold.get 列表（支持 data.module.items 及旧 data.list；自动跳过 inRefund）
        let pending = parse_pending_orders(&json!({
            "list": [
                { "commonData": { "orderId": "O_SHIP", "orderStatus": "NOT_SHIP", "inRefund": "false" } },
                { "commonData": { "orderId": "O_REFUND", "orderStatus": "NOT_SHIP", "inRefund": "true" } },
                { "commonData": { "orderId": "O_DONE", "orderStatus": "TRADE_FINISHED", "inRefund": "false" } }
            ]
        }))
        .unwrap();
        assert_eq!(pending, vec![OrderId::new("O_SHIP")]);

        // 真实线上 merchant.sold.get 返回结构：data.module.items + 数字 orderId + 中文状态「待发货」
        let real_summaries = parse_pending_shipment_summaries(&json!({
            "module": {
                "ext": {},
                "items": [
                    {
                        "buyerInfoVO": { "buyerId": 2216893145275i64, "userNick": "测试买家" },
                        "commonData": {
                            "inRefund": false,
                            "itemId": 1110082267102i64,
                            "orderId": 3316631630233001160i64,
                            "orderStatus": "待发货"
                        },
                        "itemVO": {
                            "itemInfoLines": [{ "key": "规格", "value": "2份" }],
                            "title": "小红书运营起号教程"
                        },
                        "priceVO": { "buyNum": 1, "totalPrice": "0.02" }
                    },
                    {
                        "commonData": {
                            "inRefund": true,
                            "itemId": 1110082267102i64,
                            "orderId": 3316631630233001161i64,
                            "orderStatus": "待发货"
                        }
                    }
                ]
            }
        }))
        .unwrap();
        assert_eq!(real_summaries.len(), 1);
        assert_eq!(real_summaries[0].order_id.as_str(), "3316631630233001160");
        assert_eq!(real_summaries[0].item_id.as_ref().unwrap().as_str(), "1110082267102");
        assert_eq!(real_summaries[0].buyer_id.as_ref().unwrap().as_str(), "2216893145275");
        assert_eq!(real_summaries[0].buyer_nick.as_deref(), Some("测试买家"));
        assert_eq!(real_summaries[0].sku_name.as_deref(), Some("2份"));
        assert_eq!(real_summaries[0].quantity, Some(1));

        // 真实 order.detail：从 orderInfoList 提取买家昵称 + 数字 status 兜底
        let real_detail = parse_order_detail(
            &OrderId::new("3316631630233001160"),
            &json!({
                "itemId": 1110082267102i64,
                "orderId": 3316631630233001160i64,
                "peerUserId": 2216893145275i64,
                "status": 2,
                "components": [
                    {
                        "render": "orderInfoVO",
                        "data": {
                            "itemInfo": {
                                "buyAmount": "1",
                                "skuInfo": "份数:2份",
                                "price": "0.02",
                                "title": "测试商品"
                            },
                            "orderInfoList": [
                                { "title": "买家昵称", "value": "无聊的苹果" }
                            ],
                            "priceInfo": { "amount": { "value": "0.02" } }
                        }
                    }
                ]
            }),
        )
        .unwrap();
        assert_eq!(real_detail.item_id.as_str(), "1110082267102");
        assert_eq!(real_detail.buyer_id.as_str(), "2216893145275");
        assert_eq!(real_detail.buyer_nick.as_deref(), Some("无聊的苹果"));
        assert_eq!(real_detail.sku_name.as_deref(), Some("份数:2份"));
        assert_eq!(real_detail.status, RemoteOrderStatus::Paid);
        assert_eq!(real_detail.amount_cents, Some(2));

        // merchant.rate.list 解析
        let pending_rates = parse_pending_rates(&json!({
            "module": {
                "items": [
                    {
                        "commonData": { "orderId": 9001, "itemId": 111, "sellerRateStatus": 5, "buyerRateStatus": 1 },
                        "buyerInfoVO": { "buyerId": 888 },
                        "buyerFeedback": "发货很快好评！"
                    },
                    {
                        "commonData": { "orderId": 9002, "itemId": 111, "sellerRateStatus": 5, "buyerRateStatus": 0 },
                        "buyerInfoVO": { "buyerId": 889 }
                    }
                ]
            }
        }))
        .unwrap();
        assert_eq!(pending_rates.len(), 2);
        assert!(pending_rates[0].buyer_rated);
        assert!(!pending_rates[1].buyer_rated);
    }

    #[test]
    fn parse_item_list_and_sku_detail() {
        let detail = parse_remote_item_detail(
            &ItemId::new("888001"),
            &json!({
                "itemDO": {
                    "itemId": "888001",
                    "title": "云盘会员直充",
                    "desc": "自动秒发，支持多规格",
                    "soldPrice": "19.90",
                    "originalPrice": "29.90",
                    "quantity": 50,
                    "itemStatus": 0,
                    "browseCnt": 120,
                    "wantCnt": 8,
                    "imageInfos": [{ "url": "//img.alicdn.com/a.jpg" }],
                    "skuList": [
                        {
                            "skuId": "5001001",
                            "price": 1990,
                            "quantity": 30,
                            "propertyList": [
                                { "propertyText": "时长", "valueText": "月卡", "propertyId": "1", "valueId": "11" }
                            ]
                        },
                        {
                            "skuId": "5001002",
                            "price": 4990,
                            "quantity": 20,
                            "propertyList": [
                                { "propertyText": "时长", "valueText": "季卡", "propertyId": "1", "valueId": "12" }
                            ]
                        }
                    ]
                },
                "sellerDO": { "sellerId": "22001", "nick": "测试掌柜" }
            }),
        )
        .unwrap();
        assert_eq!(detail.item_id.as_str(), "888001");
        assert_eq!(detail.image_urls, vec!["https://img.alicdn.com/a.jpg"]);
        assert_eq!(detail.skus.len(), 2);
        assert_eq!(detail.skus[0].sku_id, "5001001");
        assert_eq!(detail.skus[0].spec_text, "时长:月卡");
        assert_eq!(detail.skus[0].price_cents, Some(1990));
        assert_eq!(detail.price_text.as_deref(), Some("¥19.90 ~ ¥49.90"));

        let list = parse_personal_item_list(
            &json!({
                "nextPage": false,
                "cardList": [
                    {
                        "cardData": {
                            "id": "888001",
                            "title": "云盘会员直充",
                            "priceInfo": { "preText": "¥", "price": "19.90" },
                            "picInfo": { "picUrl": "//img.alicdn.com/a.jpg" },
                            "itemStatus": 0
                        }
                    }
                ]
            }),
            1,
            20,
        )
        .unwrap();
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].item_id.as_str(), "888001");
        assert_eq!(list.items[0].price_cents, Some(1990));

        // 鱼小铺 editdetail 响应解析
        let edit_detail = parse_seller_item_edit_detail(
            &ItemId::new("1111952004993"),
            &json!({
                "itemId": "1111952004993",
                "itemTextDTO": { "title": "美区礼品卡", "desc": "拍下自动发卡密" },
                "itemPriceDTO": { "priceInCent": "11800", "origPriceInCent": "15000" },
                "itemCatDTO": { "catId": "50025" },
                "imageInfoDOList": [
                    { "type": "0", "url": "//img.alicdn.com/card.jpg" },
                    { "type": "1", "url": "//img.alicdn.com/video_cover.jpg" }
                ],
                "itemSkuList": [
                    {
                        "skuId": "6172085644396",
                        "inventoryId": "1160173069703805170",
                        "priceInCent": "11800",
                        "quantity": "10",
                        "propertyList": [{ "propertyText": "款式", "valueText": "15美金" }]
                    }
                ]
            }),
        )
        .unwrap();
        assert_eq!(edit_detail.title, "美区礼品卡");
        assert_eq!(edit_detail.description.as_deref(), Some("拍下自动发卡密"));
        assert_eq!(edit_detail.image_urls, vec!["https://img.alicdn.com/card.jpg"]);
        assert_eq!(edit_detail.skus.len(), 1);
        assert_eq!(edit_detail.skus[0].sku_id, "6172085644396");
        assert_eq!(edit_detail.skus[0].spec_text, "款式:15美金");
        assert_eq!(edit_detail.skus[0].price_cents, Some(11800));

        // parse_pending_rates 严格校验：空对象/等待买家评价绝不误判为 buyer_rated
        let rates = parse_pending_rates(&json!({
            "module": {
                "items": [
                    {
                        "commonData": { "orderId": "ORD-WAIT", "itemId": "1110082267102" },
                        "buyerRateVO": {},
                        "rateStatusText": "等待买家评价",
                        "itemVO": { "title": "支持回评自动发卡" }
                    },
                    {
                        "commonData": { "orderId": "ORD-RATED", "itemId": "1110082267102", "buyerRateStatus": 1 },
                        "buyerRateVO": { "feedback": "发货超快，好评！", "rateTime": 1700000000000_i64 },
                        "rateStatusText": "买家已评价，待你回评"
                    }
                ]
            }
        }))
        .unwrap();
        assert_eq!(rates.len(), 2);
        assert_eq!(rates[0].order_id.as_str(), "ORD-WAIT");
        assert!(!rates[0].buyer_rated);
        assert_eq!(rates[1].order_id.as_str(), "ORD-RATED");
        assert!(rates[1].buyer_rated);
    }
}
