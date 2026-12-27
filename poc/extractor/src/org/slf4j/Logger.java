package org.slf4j;
/** Shim không làm gì: thay cho slf4j + log4j 2.11.0 (CVE-2021-44228), nên không có Log4j trong classpath. */
public class Logger {
    public void debug(String f, Object... a) {}
    public void info(String f, Object... a) {}
    public void error(String f, Object... a) {}
}
