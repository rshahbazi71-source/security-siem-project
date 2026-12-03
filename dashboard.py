import streamlit as st
import pandas as pd
import json
import time
import os

# تنظیمات صفحه وب
st.set_page_config(
    page_title="سامانه مانیتورینگ و تشخیص نفوذ (SIEM)",
    page_icon="🛡️",
    layout="wide"
)

# راست‌به‌چپ کردن ظاهر صفحه برای نمایش بی‌نقص فارسی
st.markdown("""
<style>
    .main { direction: rtl; text-align: right; }
    h1, h2, h3, p, div { text-align: right; }
</style>
""", unsafe_allow_html=True)

st.title("🛡️ سامانه هوشمند تحلیل لاگ و تشخیص نفوذ لحظه‌ای (SIEM)")
st.markdown("پایش زنده ترافیک شبکه و شناسایی خودکار حملات **Brute-Force**، **SQL Injection** و **Port/Directory Scan**")
st.divider()

LOG_FILE = "webserver_access.log"
ALERT_FILE = "security_alerts.json"

def load_data():
    logs = []
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    logs.append(json.loads(line.strip()))
                except:
                    pass
    
    alerts = []
    if os.path.exists(ALERT_FILE):
        with open(ALERT_FILE, "r", encoding="utf-8") as f:
            for line in f:
                try:
                    alerts.append(json.loads(line.strip()))
                except:
                    pass
                    
    return pd.DataFrame(logs), pd.DataFrame(alerts)

# دکمه بروزرسانی خودکار
auto_refresh = st.checkbox("بروزرسانی زنده (هر ۲ ثانیه)", value=True)

df_logs, df_alerts = load_data()

# بخش اول: کارت‌های آمار کلی
col1, col2, col3, col4 = st.columns(4)

total_logs = len(df_logs)
total_alerts = len(df_alerts)
blocked_count = df_alerts["attacker_ip"].nunique() if not df_alerts.empty else 0
accuracy = "100%" if df_alerts.empty else f"{(df_alerts['accurate_detection'].mean() * 100):.1f}%"

col1.metric("📊 کل درخواست‌های بررسی‌شده", f"{total_logs:,}")
col2.metric("🚨 کل حملات شناسایی‌شده", f"{total_alerts:,}")
col3.metric("⛔ آی‌پی‌های مسدودشده", f"{blocked_count}")
col4.metric("🎯 دقت تشخیص سیستم", accuracy)

st.divider()

# بخش دوم: نمودارها و جدول هشدارها
left_col, right_col = st.columns([1, 1.5])

with left_col:
    st.subheader("📈 توزیع نوع حملات شناسایی‌شده")
    if not df_alerts.empty:
        attack_counts = df_alerts["attack_type"].value_counts()
        st.bar_chart(attack_counts, color="#ff4b4b")
    else:
        st.info("هنوز حمله‌ای ثبت نشده است.")

with right_col:
    st.subheader("🚨 آخرین هشدارهای امنیتی و آی‌پی‌های مسدودشده")
    if not df_alerts.empty:
        display_df = df_alerts[["event_time", "attacker_ip", "attack_type", "details", "action_taken"]].tail(10)
        display_df.columns = ["زمان رویداد", "آی‌پی مهاجم", "نوع حمله", "جزئیات", "اقدام خودکار"]
        st.dataframe(display_df.iloc[::-1], use_container_width=True, hide_index=True)
    else:
        st.success("وضعیت شبکه عادی است. هیچ تهدیدی شناسایی نشده.")

# بخش سوم: نمایش آخرین لاگ‌های خام سرور
st.subheader("📜 جریان زنده لاگ‌های ورودی سرور (آخرین ۵ رکورد)")
if not df_logs.empty:
    st.dataframe(df_logs.tail(5).iloc[::-1], use_container_width=True, hide_index=True)

if auto_refresh:
    time.sleep(2)
    st.rerun()