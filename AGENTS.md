# netparse 开发说明

遵循 [gatework Go 工程规范（go-standards/STANDARD.md）](https://github.com/gatework/go-standards/blob/v1.4.0/STANDARD.md)，新增包先登记 `architecture.yaml`，提交前执行 `make check` 和 `make fuzz`。

只保留独立、无 I/O 的厂商语法与观测值。业务判断、设备命令和数据库由消费方维护。
不得导入业务模块或连接器。未知字段引用源码行号，禁止输出口令、密钥或原始错误行。
使用合成样本和可执行 Example 验证契约。依赖固定正式标签，不提交 go.work 或 replace。
